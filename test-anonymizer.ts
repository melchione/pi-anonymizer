/**
 * Banc de test local pour extensions/anonymizer.ts
 * Charge l'extension avec un mock d'ExtensionAPI et exécute les vrais outils.
 * Usage : bun test-anonymizer.ts "<fichier.pdf>"
 */
import { execFile } from "node:child_process";
import { readFileSync, existsSync } from "node:fs";
import anonymizerExtension from "./extensions/anonymizer";

const tools: Record<string, any> = {};
const commands: Record<string, any> = {};

const piMock = {
	registerTool: (t: any) => (tools[t.name] = t),
	registerCommand: (name: string, cmd: any) => (commands[name] = cmd),
	on: () => {},
	sendUserMessage: () => {},
	appendEntry: () => {},
	exec: (cmd: string, args: string[], opts?: any) =>
		new Promise((resolve) => {
			execFile(
				cmd,
				args,
				{ cwd: opts?.cwd, signal: opts?.signal, maxBuffer: 100 * 1024 * 1024 },
				(err: any, stdout, stderr) => {
					resolve({
						stdout: String(stdout),
						stderr: String(stderr),
						code: err ? (typeof err.code === "number" ? err.code : 1) : 0,
						killed: Boolean(err?.killed),
					});
				},
			);
		}),
};

anonymizerExtension(piMock as any);
console.log("Outils enregistrés  :", Object.keys(tools).join(", "));
console.log("Commandes           :", Object.keys(commands).join(", "));

const ctx = { cwd: process.cwd(), hasUI: false, ui: { notify: (m: string) => console.log("[notify]", m) } };
const pdfPath = process.argv[2];
if (!pdfPath) throw new Error("Usage: bun test-anonymizer.ts <fichier>");

/* ---- 1. anonymize ------------------------------------------------- */
console.log("\n=== TEST 1 : anonymize (PDF) ===");
const t0 = Date.now();
const res = await tools.anonymize.execute(
	"t1",
	{ path: pdfPath },
	undefined,
	(u: any) => console.log("[progress]", u?.details?.progress ?? ""),
	ctx,
);
console.log(`Durée : ${((Date.now() - t0) / 1000).toFixed(1)}s`);
console.log("\n--- content (ce que verrait le LLM cloud) ---");
console.log(res.content.map((c: any) => c.text).join("\n"));

const outputPath: string = res.details.outputPath;
const applied: any[] = res.details.applied;

/* ---- 2. Contrôle anti-fuite --------------------------------------- */
console.log("\n=== TEST 2 : contrôle anti-fuite ===");
const anonText = readFileSync(outputPath, "utf8");
const boundary = (term: string) => {
	const esc = term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
	return new RegExp(`(?<![\\p{L}\\p{N}])${esc}(?![\\p{L}\\p{N}])`, "u");
};
let leaks = 0;
for (const a of applied) {
	if (boundary(a.original).test(anonText)) {
		console.log(`❌ FUITE dans le fichier anonymisé : "${a.original}"`);
		leaks++;
	}
}
console.log(leaks === 0 ? `✅ Aucune des ${applied.length} entités masquées ne subsiste dans ${outputPath}` : `❌ ${leaks} fuite(s)`);

// Le content renvoyé au LLM ne doit contenir AUCUN original
const llmVisible = res.content.map((c: any) => c.text).join("\n");
let contentLeaks = 0;
for (const a of applied) {
	if (llmVisible.includes(a.original)) {
		console.log(`❌ FUITE vers le LLM (content) : "${a.original}"`);
		contentLeaks++;
	}
}
console.log(contentLeaks === 0 ? "✅ Aucun original dans le content destiné au LLM" : `❌ ${contentLeaks} fuite(s) vers le LLM`);

/* ---- 3. deanonymize (aller-retour) --------------------------------- */
console.log("\n=== TEST 3 : deanonymize (aller-retour) ===");
const res2 = await tools.deanonymize.execute("t2", { path: outputPath }, undefined, undefined, ctx);
console.log(res2.content.map((c: any) => c.text).join("\n"));
const restoredPath: string = res2.details.outputPath;
const restoredText = readFileSync(restoredPath, "utf8");
let missing = 0;
for (const a of applied) {
	if (!restoredText.includes(a.original) ) {
		// variantes : l'entrée canonique doit au moins réapparaître si son token était présent
		if (anonText.includes(a.token)) {
			console.log(`⚠️ Non restauré : ${a.token} (${a.original})`);
			missing++;
		}
	}
}
console.log(missing === 0 ? "✅ Tous les tokens présents ont été restaurés" : `❌ ${missing} restauration(s) manquante(s)`);
console.log("Tokens résiduels dans le fichier restauré :", (restoredText.match(/\[\[[A-Z]+_\d+\]\]/g) ?? []).length);

/* ---- 4. anonymizer_config ------------------------------------------ */
console.log("\n=== TEST 4 : anonymizer_config ===");
const cfg = await tools.anonymizer_config.execute("t3", { action: "list_vault" }, undefined, undefined, ctx);
console.log(cfg.content[0].text);
const add = await tools.anonymizer_config.execute(
	"t4",
	{ action: "add_term", term: "TERME-TEST-XYZ", category: "ORG" },
	undefined, undefined, ctx,
);
console.log(add.content[0].text);
const rm = await tools.anonymizer_config.execute(
	"t5",
	{ action: "remove_term", term: "TERME-TEST-XYZ" },
	undefined, undefined, ctx,
);
console.log(rm.content[0].text);

/* ---- 5. anonymize sur texte direct --------------------------------- */
console.log("\n=== TEST 5 : anonymize (texte direct, WhatsApp) ===");
const wa = [
	"[7/7/26, 3:49:25 PM] Paul M: mon email c'est paul.m@example.fr et mon tel 06 12 34 56 78",
	"[7/7/26, 3:50:39 PM] ~ Marie Jeanne Dupont: ok je note, mon IBAN FR76 3000 6000 0112 3456 7890 189",
].join("\n");
const res5 = await tools.anonymize.execute("t6", { text: wa }, undefined, undefined, ctx);
const out5 = res5.content.map((c: any) => c.text).join("\n");
console.log(out5);
const mustBeMasked = ["Paul M", "Marie Jeanne Dupont", "paul.m@example.fr", "06 12 34 56 78", "FR76 3000 6000 0112 3456 7890 189"];
let waLeaks = 0;
for (const s of mustBeMasked) {
	const anonPart = out5.split("--- TEXTE ANONYMISÉ ---")[1] ?? "";
	if (boundary(s).test(anonPart)) {
		console.log(`❌ FUITE WhatsApp : "${s}"`);
		waLeaks++;
	}
}
console.log(waLeaks === 0 ? "✅ WhatsApp : expéditeurs, email, téléphone, IBAN masqués" : `❌ ${waLeaks} fuite(s)`);

/* ---- Résumé du vault (local) ---------------------------------------- */
console.log("\n=== Vault (aperçu local, tokens seulement) ===");
const vault = JSON.parse(readFileSync(".pi/anonymizer/vault.json", "utf8"));
console.log(`${vault.entries.length} entrées, catégories :`,
	Object.entries(vault.entries.reduce((m: any, e: any) => ((m[e.category] = (m[e.category] ?? 0) + 1), m), {}))
		.map(([c, n]) => `${c}=${n}`).join(", "));
console.log("gitignore contient .pi/anonymizer/ :", existsSync(".gitignore") && readFileSync(".gitignore", "utf8").includes(".pi/anonymizer/") ? "✅" : "❌");
