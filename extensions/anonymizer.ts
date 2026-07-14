/**
 * Anonymizer — Pseudonymisation réversible de documents pour LLM cloud.
 *
 * Pipeline "Renforcé" :
 *   Regex → Parseur de format (WhatsApp) → Dictionnaire → Vault existant
 *   → Ollama NER MULTI-PASSES (local) → Passe d'audit Ollama
 *   → REVUE HUMAINE PAR CHECKBOXES → remplacement ciblé par ligne → écriture
 *
 * - Coffre local : .pi/anonymizer/vault.json (jamais envoyé au LLM, gitignoré)
 * - Candidats de revue : .pi/anonymizer/reviews/<doc>.json (avec n° de lignes)
 * - PDF non scannés : conversion locale en Markdown via Python 3 (pymupdf4llm)
 * - Outils agent : anonymize, deanonymize, anonymizer_config
 * - Commandes    : /anonymize <fichier>, /deanonymize <fichier>, /vault
 *
 * GARANTIE DE CONCEPTION : les valeurs originales ne sont JAMAIS retournées
 * dans le champ `content` des outils (qui part au LLM). Elles n'apparaissent
 * que dans `details` (rendu local), la TUI et les fichiers locaux.
 */

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { DynamicBorder, getMarkdownTheme } from "@earendil-works/pi-coding-agent";
import { StringEnum } from "@earendil-works/pi-ai";
import { Container, Key, Markdown, matchesKey, Text, truncateToWidth } from "@earendil-works/pi-tui";
import { Type } from "typebox";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, extname, isAbsolute, join } from "node:path";

/* ------------------------------------------------------------------ */
/* Types                                                                */
/* ------------------------------------------------------------------ */

type Category =
	| "PERSON"
	| "ORG"
	| "EMAIL"
	| "PHONE"
	| "IBAN"
	| "IP"
	| "SSN"
	| "ID" // SIREN, SIRET, n° RCS, n° de série…
	| "DOB" // date/lieu de naissance
	| "URL"
	| "ADDRESS"
	| "MISC";

const CATEGORIES: Category[] = [
	"PERSON",
	"ORG",
	"EMAIL",
	"PHONE",
	"IBAN",
	"IP",
	"SSN",
	"ID",
	"DOB",
	"URL",
	"ADDRESS",
	"MISC",
];

interface VaultEntry {
	token: string; // "[[PERSON_1]]"
	original: string; // "Marie Jeanne Dupont"
	category: Category;
	variants: string[]; // ["Dupont", "Marie Jeanne", "M. Dupont"]
	source: string; // regex | format | dictionary | llm | audit | manual | vault
}

interface Vault {
	version: 1;
	counters: Record<string, number>;
	entries: VaultEntry[];
	dictionary: { term: string; category: Category }[];
	config: {
		ollamaUrl: string;
		ollamaModel: string;
		ollamaEnabled: boolean;
		nerPasses: number;
		auditEnabled: boolean;
		variantsEnabled: boolean;
	};
}

/** Candidat d'anonymisation, avec traçabilité complète. */
interface Candidate {
	text: string;
	category: Category;
	sources: string[]; // ["regex", "llm#1", "llm#2", "audit", …]
	lines: number[]; // numéros de lignes (1-based) où le texte apparaît
	count: number; // occurrences totales
	known: boolean; // déjà présent dans le vault (docs précédents)
	approved: boolean;
}

interface AppliedEntry {
	token: string;
	original: string;
	category: Category;
	source: string;
	count: number;
	lines: number[];
}

interface DetectionResult {
	candidates: Candidate[];
	ollamaStatus: string;
	auditStatus: string;
	warnings: string[];
}

/* ------------------------------------------------------------------ */
/* Constantes de détection                                              */
/* ------------------------------------------------------------------ */

const REGEX_DETECTORS: { category: Category; regex: RegExp }[] = [
	{ category: "URL", regex: /https?:\/\/[^\s)>\]"']+/g },
	{ category: "EMAIL", regex: /[\w.+-]+@[\w-]+\.[\w.-]+\b/g },
	{
		category: "IBAN",
		regex: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,8}(?: ?[A-Z0-9]{1,3})?\b/g,
	},
	{
		category: "SSN",
		regex: /\b[12]\s?\d{2}\s?(?:0[1-9]|1[0-2])\s?(?:\d{2}|2[AB])\s?\d{3}\s?\d{3}(?:\s?\d{2})?\b/g,
	},
	{
		category: "PHONE",
		regex: /(?:(?:\+|00)33[\s.-]?|0)[1-9](?:[\s.-]?\d{2}){4}\b/g,
	},
	{ category: "PHONE", regex: /\+\d{1,3}(?:[\s.-]?\d{2,4}){2,5}\b/g },
	{ category: "IP", regex: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g },
	// SIREN (9 chiffres) / SIRET (14 chiffres), formatés par groupes de 3 : "922 364 443"
	{ category: "ID", regex: /\b\d{3}[ .]\d{3}[ .]\d{3}(?:[ .]\d{5})?\b/g },
	// Date (et lieu) de naissance : "né le 13 août 1983 à Marseille (13)"
	{
		category: "DOB",
		regex: /\bnée?\s+le\s+\d{1,2}(?:er)?\s+[\wà-ÿ]+\s+\d{4}(?:\s+à\s+[A-ZÀ-Ý][\wà-ÿ' -]{1,40}(?:\s*\(\d{2,3}\))?)?/gi,
	},
	// Adresse : numéro + type de voie + nom de voie : "88, boulevard Françoise Duparc"
	{
		category: "ADDRESS",
		regex: /\b\d{1,4}\s*(?:bis|ter)?\s*,?\s+(?:rue|boulevard|bd|avenue|av\.?|impasse|chemin|all[ée]e|place|quai|cours|route|square)\s+[^\n,;.]{2,50}/gi,
	},
	// Code postal + ville : "13004 Marseille"
	{ category: "ADDRESS", regex: /\b\d{5}\s+[A-ZÀ-Ý][\wà-ÿ'-]+(?:\s+[A-ZÀ-Ý][\wà-ÿ'-]+)*/g },
];

// [7/7/26, 3:49:25 PM] Paul M: message   (export iOS)
const WHATSAPP_IOS =
	/^\[\d{1,2}\/\d{1,2}\/\d{2,4},? \d{1,2}:\d{2}(?::\d{2})?(?: ?[AP]M)?\]\s*(~\s*)?([^:\n]{1,60}):/gm;
// 7/7/26, 3:49 PM - Paul M: message      (export Android)
const WHATSAPP_ANDROID =
	/^\d{1,2}\/\d{1,2}\/\d{2,4},? \d{1,2}:\d{2}(?::\d{2})?(?: ?[AP]M)?\s+-\s+(~\s*)?([^:\n]{1,60}):/gm;

const NER_STOPWORDS = new Set([
	"le", "la", "les", "un", "une", "des", "de", "du", "et", "ou",
	"the", "a", "an", "and", "or", "of",
	"page", "figure", "chapitre", "chapter", "table", "tableau",
	"monsieur", "madame", "bonjour", "merci", "cordialement",
]);

// Prompts NER multi-passes : angles différents pour maximiser la couverture.
const NER_PROMPTS: { instr: string; temp: number }[] = [
	{
		instr:
			"Extract ALL person names, organization/company names and postal addresses.",
		temp: 0,
	},
	{
		instr:
			"Be EXHAUSTIVE. Extract every identifying string: person names (full, partial, " +
			"initials, signatures), company/brand names, product references, serial numbers, " +
			"registration numbers, street addresses, cities tied to a person or company.",
		temp: 0.4,
	},
	{
		instr:
			"Final sweep. List ANY remaining string that could directly or indirectly identify " +
			"a person or an organization (aliases, letterheads, job titles with names, unique references).",
		temp: 0.7,
	},
];

const TOKEN_RE = /\[\[\s*([A-Z]+_\d+)\s*\]\]/g;

/* ------------------------------------------------------------------ */
/* Script Python embarqué : conversion PDF → Markdown (100% local)      */
/* ------------------------------------------------------------------ */

const PDF_SCRIPT = `import sys, json

def main():
    path = sys.argv[1]
    try:
        import fitz
    except ImportError:
        print(json.dumps({"ok": False, "error": "missing_dependency"}))
        return
    try:
        doc = fitz.open(path)
    except Exception as e:
        print(json.dumps({"ok": False, "error": "open_failed", "detail": str(e)}))
        return
    meta = {}
    for k in ("author", "title", "subject", "creator", "producer"):
        v = (doc.metadata or {}).get(k)
        if v:
            meta[k] = v
    figures = []
    scanned = []
    page_texts = []
    for i in range(doc.page_count):
        page = doc.load_page(i)
        text = page.get_text().strip()
        imgs = page.get_images(full=True)
        for j in range(len(imgs)):
            figures.append({"page": i + 1, "index": j + 1})
        if len(text) < 30 and len(imgs) > 0:
            scanned.append(i + 1)
        page_texts.append(text)
    converter = "pymupdf"
    md_pages = page_texts
    try:
        import pymupdf4llm
        chunks = pymupdf4llm.to_markdown(path, page_chunks=True, write_images=False)
        md_pages = [c.get("text", "") for c in chunks]
        converter = "pymupdf4llm"
    except ImportError:
        pass
    except Exception:
        md_pages = page_texts
    parts = []
    for i, t in enumerate(md_pages):
        parts.append("<!-- page: " + str(i + 1) + " -->")
        for f in figures:
            if f["page"] == i + 1:
                parts.append("[FIGURE " + str(f["index"]) + ", page " + str(f["page"]) + "]")
        parts.append(t)
    md = "\\n\\n".join(parts)
    print(json.dumps({"ok": True, "markdown": md, "meta": meta, "pages": doc.page_count,
                      "figures": len(figures), "scanned_pages": scanned, "converter": converter}))

main()
`;

/* ------------------------------------------------------------------ */
/* Composant TUI : liste à checkboxes scrollable                        */
/* ------------------------------------------------------------------ */

interface CheckboxItem {
	label: string;
	details?: string;
	checked: boolean;
}

class CheckboxList {
	private cursor = 0;
	private scrollOffset = 0;
	private readonly maxVisible = 14;

	constructor(
		private title: string,
		private items: CheckboxItem[],
		private theme: any,
		private tui: any,
		private done: (result: boolean[] | null) => void,
	) {}

	invalidate(): void {}

	handleInput(data: string): void {
		if (matchesKey(data, Key.up)) {
			this.cursor = Math.max(0, this.cursor - 1);
		} else if (matchesKey(data, Key.down)) {
			this.cursor = Math.min(this.items.length - 1, this.cursor + 1);
		} else if (matchesKey(data, Key.space)) {
			this.items[this.cursor].checked = !this.items[this.cursor].checked;
		} else if (data === "a") {
			const allOn = this.items.every((i) => i.checked);
			for (const i of this.items) i.checked = !allOn;
		} else if (matchesKey(data, Key.enter)) {
			this.done(this.items.map((i) => i.checked));
			return;
		} else if (matchesKey(data, Key.escape)) {
			this.done(null);
			return;
		} else {
			return;
		}
		if (this.cursor < this.scrollOffset) this.scrollOffset = this.cursor;
		if (this.cursor >= this.scrollOffset + this.maxVisible) {
			this.scrollOffset = this.cursor - this.maxVisible + 1;
		}
		this.tui.requestRender();
	}

	render(width: number): string[] {
		const t = this.theme;
		const lines: string[] = [];
		lines.push(t.fg("accent", t.bold(this.title)));
		lines.push("");
		const end = Math.min(this.items.length, this.scrollOffset + this.maxVisible);
		if (this.scrollOffset > 0) lines.push(t.fg("muted", `  ↑ ${this.scrollOffset} de plus`));
		for (let i = this.scrollOffset; i < end; i++) {
			const item = this.items[i];
			const box = item.checked ? t.fg("success", "[x]") : t.fg("muted", "[ ]");
			const details = item.details ? t.fg("muted", `  ${item.details}`) : "";
			let line = `${box} ${item.label}${details}`;
			line = i === this.cursor ? t.fg("accent", "❯ ") + line : "  " + line;
			lines.push(truncateToWidth(line, width, "…"));
		}
		if (end < this.items.length) lines.push(t.fg("muted", `  ↓ ${this.items.length - end} de plus`));
		const n = this.items.filter((i) => i.checked).length;
		lines.push("");
		lines.push(
			t.fg(
				"muted",
				`${n}/${this.items.length} coché(s) — ↑↓ naviguer · espace cocher · a tout · entrée valider · échap annuler`,
			),
		);
		return lines;
	}
}

/* ------------------------------------------------------------------ */
/* Extension                                                            */
/* ------------------------------------------------------------------ */

export default function anonymizerExtension(pi: ExtensionAPI) {
	/* ---------------------------- Vault ---------------------------- */

	function vaultDir(cwd: string): string {
		return join(cwd, ".pi", "anonymizer");
	}

	function defaultVault(): Vault {
		return {
			version: 1,
			counters: {},
			entries: [],
			dictionary: [],
			config: {
				ollamaUrl: "http://localhost:11434",
				ollamaModel: "llama3.1",
				ollamaEnabled: true,
				nerPasses: 3,
				auditEnabled: true,
				variantsEnabled: true,
			},
		};
	}

	function loadVault(cwd: string): Vault {
		const p = join(vaultDir(cwd), "vault.json");
		if (!existsSync(p)) return defaultVault();
		try {
			const raw = JSON.parse(readFileSync(p, "utf8")) as Partial<Vault>;
			const base = defaultVault();
			return {
				...base,
				...raw,
				config: { ...base.config, ...(raw.config ?? {}) },
				counters: raw.counters ?? {},
				entries: raw.entries ?? [],
				dictionary: raw.dictionary ?? [],
			} as Vault;
		} catch {
			return defaultVault();
		}
	}

	function saveVault(cwd: string, vault: Vault): void {
		const dir = vaultDir(cwd);
		mkdirSync(dir, { recursive: true });
		writeFileSync(join(dir, "vault.json"), JSON.stringify(vault, null, 2), "utf8");
		ensureGitignore(cwd);
	}

	function ensureGitignore(cwd: string): void {
		const gi = join(cwd, ".gitignore");
		const line = ".pi/anonymizer/";
		let content = existsSync(gi) ? readFileSync(gi, "utf8") : "";
		if (!content.split(/\r?\n/).some((l) => l.trim() === line)) {
			content += (content === "" || content.endsWith("\n") ? "" : "\n") + line + "\n";
			writeFileSync(gi, content, "utf8");
		}
	}

	function saveReview(cwd: string, docName: string, candidates: Candidate[]): string {
		const dir = join(vaultDir(cwd), "reviews");
		mkdirSync(dir, { recursive: true });
		const p = join(dir, `${docName.replace(/[^\w.-]+/g, "_")}.json`);
		writeFileSync(
			p,
			JSON.stringify({ document: docName, reviewedAt: new Date().toISOString(), candidates }, null, 2),
			"utf8",
		);
		return p;
	}

	/* ------------------------ Moteur de détection ------------------ */

	function escapeRegex(s: string): string {
		return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
	}

	function boundaryRegex(term: string, flags = "gu"): RegExp {
		const esc = escapeRegex(term);
		const wordish = /^[\p{L}\p{N}]/u.test(term) && /[\p{L}\p{N}]$/u.test(term);
		return wordish
			? new RegExp(`(?<![\\p{L}\\p{N}])${esc}(?![\\p{L}\\p{N}])`, flags)
			: new RegExp(esc, flags);
	}

	function containsTerm(text: string, term: string): boolean {
		return boundaryRegex(term).test(text);
	}

	/** Occurrences d'un terme : lignes (1-based) + total. Gère les termes
	 *  multi-lignes (césures issues de l'extraction PDF). */
	function findOccurrences(
		lines: string[],
		fullText: string,
		term: string,
	): { lines: number[]; count: number } {
		if (term.includes("\n")) {
			// Terme multi-lignes : recherche sur le texte complet,
			// la ligne enregistrée est celle du début du match.
			const found: number[] = [];
			let count = 0;
			for (const m of fullText.matchAll(boundaryRegex(term))) {
				found.push(fullText.slice(0, m.index ?? 0).split("\n").length);
				count++;
			}
			return { lines: found, count };
		}
		const found: number[] = [];
		let count = 0;
		const re = boundaryRegex(term);
		for (let i = 0; i < lines.length; i++) {
			const matches = lines[i].match(re);
			if (matches && matches.length > 0) {
				found.push(i + 1);
				count += matches.length;
			}
		}
		return { lines: found, count };
	}

	function generateVariants(name: string): string[] {
		const parts = name.split(/\s+/).filter(Boolean);
		if (parts.length < 2) return [];
		const out = new Set<string>();
		const first = parts[0];
		const last = parts[parts.length - 1];
		if (last.length >= 3) out.add(last);
		if (first.length >= 3) out.add(first);
		if (parts.length >= 3) out.add(parts.slice(0, -1).join(" "));
		if (last.length >= 3) out.add(`${first[0]}. ${last}`);
		out.delete(name);
		return [...out];
	}

	function buildIndex(vault: Vault): Map<string, VaultEntry> {
		const index = new Map<string, VaultEntry>();
		for (const e of vault.entries) {
			index.set(e.original.toLowerCase(), e);
			for (const v of e.variants) index.set(v.toLowerCase(), e);
		}
		return index;
	}

	function tokenFor(
		vault: Vault,
		index: Map<string, VaultEntry>,
		original: string,
		category: Category,
		source: string,
	): VaultEntry {
		const key = original.toLowerCase();
		const existing = index.get(key);
		if (existing) return existing;
		const n = (vault.counters[category] ?? 0) + 1;
		vault.counters[category] = n;
		const entry: VaultEntry = {
			token: `[[${category}_${n}]]`,
			original,
			category,
			variants: [],
			source,
		};
		if (category === "PERSON" && vault.config.variantsEnabled) {
			for (const v of generateVariants(original)) {
				if (!index.has(v.toLowerCase())) entry.variants.push(v);
			}
		}
		vault.entries.push(entry);
		index.set(key, entry);
		for (const v of entry.variants) index.set(v.toLowerCase(), entry);
		return entry;
	}

	/* --------------------------- Ollama ---------------------------- */

	async function ollamaAvailable(url: string): Promise<boolean> {
		try {
			const res = await fetch(`${url}/api/tags`, { signal: AbortSignal.timeout(2000) });
			return res.ok;
		} catch {
			return false;
		}
	}

	function chunkText(text: string, maxLen = 4000): string[] {
		const chunks: string[] = [];
		let current = "";
		for (const para of text.split(/\n\n+/)) {
			if (current.length + para.length + 2 > maxLen && current) {
				chunks.push(current);
				current = "";
			}
			current += (current ? "\n\n" : "") + para;
			while (current.length > maxLen) {
				chunks.push(current.slice(0, maxLen));
				current = current.slice(maxLen);
			}
		}
		if (current) chunks.push(current);
		return chunks;
	}

	async function ollamaGenerate(
		vault: Vault,
		prompt: string,
		temperature: number,
		signal?: AbortSignal,
	): Promise<string> {
		const res = await fetch(`${vault.config.ollamaUrl}/api/generate`, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({
				model: vault.config.ollamaModel,
				prompt,
				stream: false,
				format: "json",
				options: { temperature },
			}),
			signal,
		});
		if (!res.ok) throw new Error(`Ollama HTTP ${res.status} ${res.statusText}`);
		const data = (await res.json()) as { response: string };
		return data.response;
	}

	function parseEntities(raw: string): { text: string; category: string }[] {
		const tryParse = (s: string): { text: string; category: string }[] | null => {
			try {
				const obj = JSON.parse(s);
				const arr = Array.isArray(obj) ? obj : obj?.entities;
				if (!Array.isArray(arr)) return null;
				return arr.filter((e) => e && typeof e.text === "string");
			} catch {
				return null;
			}
		};
		let result = tryParse(raw);
		if (!result) {
			const start = raw.indexOf("{");
			const end = raw.lastIndexOf("}");
			if (start >= 0 && end > start) result = tryParse(raw.slice(start, end + 1));
		}
		return result ?? [];
	}

	function mapNerCategory(cat: string): Category {
		const c = cat.toUpperCase();
		if ((CATEGORIES as string[]).includes(c)) return c as Category;
		if (c === "LOCATION" || c === "CITY" || c === "GPE") return "ADDRESS";
		if (c === "COMPANY" || c === "BRAND") return "ORG";
		if (c === "PRODUCT" || c === "SERIAL" || c === "REFERENCE") return "ID";
		return "MISC";
	}

	function filterNerEntity(candidate: string): boolean {
		const c = candidate.trim();
		if (c.length < 2 || c.length > 80) return false;
		if (c.includes("[[")) return false;
		if (/^\d+$/.test(c) && c.length < 5) return false;
		if (NER_STOPWORDS.has(c.toLowerCase())) return false;
		return true;
	}

	/* ---------------------- Pipeline de détection ------------------ */

	/**
	 * Candidat incertain : proposé UNIQUEMENT par le LLM local, dans UNE seule
	 * passe, et commençant par une minuscule (« mon email », « le contrat »…).
	 * → pré-décoché en revue interactive, écarté en mode automatique.
	 */
	function isUncertain(c: Candidate): boolean {
		const llmOnly = c.sources.every((s) => /^(llm#\d+|audit)$/.test(s));
		if (!llmOnly) return false;
		const passes = new Set(c.sources.filter((s) => s.startsWith("llm#")));
		if (passes.size >= 2) return false;
		return /^[a-zà-ÿ]/.test(c.text);
	}

	function makeAddCandidate(map: Map<string, Candidate>, lines: string[], fullText: string) {
		return (text: string, category: Category, source: string, known = false): void => {
			const t = text.trim();
			if (t.length < 2) return;
			const key = t.toLowerCase();
			const existing = map.get(key);
			if (existing) {
				if (!existing.sources.includes(source)) existing.sources.push(source);
				if (existing.category === "MISC" && category !== "MISC") existing.category = category;
				existing.known = existing.known || known;
				return;
			}
			const occ = findOccurrences(lines, fullText, t);
			if (occ.count === 0) return;
			map.set(key, {
				text: t,
				category,
				sources: [source],
				lines: occ.lines,
				count: occ.count,
				known,
				approved: true, // pré-coché par défaut ; l'humain décoche les faux positifs
			});
		};
	}

	async function detectCandidates(
		rawText: string,
		vault: Vault,
		opts: {
			signal?: AbortSignal;
			onProgress?: (msg: string) => void;
			extraTerms?: { text: string; category: Category; source: string }[];
		} = {},
	): Promise<DetectionResult> {
		const warnings: string[] = [];
		const lines = rawText.split("\n");
		const map = new Map<string, Candidate>();
		const add = makeAddCandidate(map, lines, rawText);

		opts.onProgress?.("Détection locale (regex, formats, dictionnaire, vault)…");

		// 0. Termes injectés (ex. métadonnées PDF)
		for (const e of opts.extraTerms ?? []) add(e.text, e.category, e.source);

		// 1. Regex structurelles
		for (const d of REGEX_DETECTORS) {
			for (const m of rawText.matchAll(d.regex)) {
				const v = m[0].trim();
				if (v.length >= 4 && !v.includes("[[")) add(v, d.category, "regex");
			}
		}

		// 2. Parseur de format : expéditeurs WhatsApp (déterministe)
		for (const re of [WHATSAPP_IOS, WHATSAPP_ANDROID]) {
			for (const m of rawText.matchAll(re)) {
				const name = m[2].trim().replace(/^~\s*/, "");
				if (name.length >= 2 && !name.includes("[[")) add(name, "PERSON", "format");
			}
		}

		// 3. Dictionnaire personnalisé
		for (const item of vault.dictionary) add(item.term, item.category, "dictionary");

		// 4. Entités déjà connues du vault (cohérence inter-documents)
		for (const e of vault.entries) {
			add(e.original, e.category, "vault", true);
			for (const v of e.variants) add(v, e.category, "vault", true);
		}

		// 5. Renfort IA locale : NER MULTI-PASSES
		let ollamaStatus = "désactivé";
		if (vault.config.ollamaEnabled) {
			if (await ollamaAvailable(vault.config.ollamaUrl)) {
				const passes = Math.max(1, Math.min(vault.config.nerPasses, 5));
				let failures = 0;
				const chunks = chunkText(rawText);
				for (let p = 0; p < passes; p++) {
					const { instr, temp } = NER_PROMPTS[p % NER_PROMPTS.length];
					for (let i = 0; i < chunks.length; i++) {
						opts.onProgress?.(
							`Détection IA locale — passe ${p + 1}/${passes}, segment ${i + 1}/${chunks.length}…`,
						);
						try {
							const prompt =
								`You are a PII detection engine. ${instr} ` +
								`Respond ONLY with JSON of the form ` +
								`{"entities":[{"text":"...","category":"PERSON"}]} where category is one of ` +
								`PERSON, ORG, ADDRESS, ID, MISC.\n\nTEXT:\n${chunks[i]}`;
							const raw = await ollamaGenerate(vault, prompt, temp, opts.signal);
							for (const e of parseEntities(raw)) {
								if (!filterNerEntity(e.text)) continue;
								add(e.text.trim(), mapNerCategory(String(e.category ?? "")), `llm#${p + 1}`);
							}
						} catch (err) {
							failures++;
							if (failures > 3) throw err;
						}
					}
				}
				ollamaStatus = `utilisé (${vault.config.ollamaModel}, ${passes} passe(s))`;
			} else {
				ollamaStatus = "indisponible";
				warnings.push(
					`Ollama injoignable sur ${vault.config.ollamaUrl} — seules les couches ` +
						`déterministes (regex, formats, dictionnaire) ont été utilisées. ` +
						`Lancez \`ollama serve\` pour une meilleure couverture.`,
				);
			}
		}

		// 6. Passe d'audit sur une anonymisation provisoire
		let auditStatus = "désactivé";
		if (vault.config.auditEnabled && ollamaStatus.startsWith("utilisé")) {
			try {
				let provisional = rawText;
				for (const c of [...map.values()].sort((a, b) => b.text.length - a.text.length)) {
					provisional = provisional.replace(boundaryRegex(c.text), "[[MASKED]]");
				}
				const chunks = chunkText(provisional);
				let residuals = 0;
				for (let i = 0; i < chunks.length; i++) {
					opts.onProgress?.(`Passe d'audit — segment ${i + 1}/${chunks.length}…`);
					const prompt =
						`The following text is supposed to be fully anonymized. Placeholders like ` +
						`[[MASKED]] or [[PERSON_1]] are ALREADY anonymized — ignore them. ` +
						`Find any RESIDUAL personal data: real person names, organization names, emails, ` +
						`phone numbers, postal addresses, identifying numbers. Respond ONLY with JSON: ` +
						`{"entities":[{"text":"...","category":"PERSON"}]}. If nothing remains, respond ` +
						`{"entities":[]}.\n\nTEXT:\n${chunks[i]}`;
					const raw = await ollamaGenerate(vault, prompt, 0, opts.signal);
					for (const e of parseEntities(raw)) {
						if (!filterNerEntity(e.text)) continue;
						if (map.has(e.text.trim().toLowerCase())) continue;
						const before = map.size;
						add(e.text.trim(), mapNerCategory(String(e.category ?? "")), "audit");
						if (map.size > before) residuals++;
					}
				}
				auditStatus = residuals > 0 ? `${residuals} résidu(s) supplémentaire(s) détecté(s)` : "ok — aucun résidu détecté";
			} catch (err) {
				auditStatus = `erreur: ${err instanceof Error ? err.message : String(err)}`;
				warnings.push("La passe d'audit a échoué — revue humaine d'autant plus importante.");
			}
		} else if (vault.config.auditEnabled) {
			auditStatus = "non exécuté (Ollama indisponible)";
		}

		// Tri : catégorie puis première ligne d'apparition
		const candidates = [...map.values()].sort(
			(a, b) => a.category.localeCompare(b.category) || (a.lines[0] ?? 0) - (b.lines[0] ?? 0),
		);
		// Pré-cochage : les candidats incertains sont décochés par défaut
		for (const c of candidates) c.approved = !isUncertain(c);
		return { candidates, ollamaStatus, auditStatus, warnings };
	}

	/* ------------- Application ciblée par ligne des candidats ------- */

	function applyCandidates(
		rawText: string,
		vault: Vault,
		candidates: Candidate[],
	): { text: string; applied: AppliedEntry[] } {
		const index = buildIndex(vault);
		const approved = candidates
			.filter((c) => c.approved)
			.sort((a, b) => b.text.length - a.text.length); // longs d'abord

		const applied: AppliedEntry[] = [];
		const record = (entry: VaultEntry, c: Candidate, count: number) => {
			if (count === 0) return;
			const existing = applied.find((a) => a.token === entry.token);
			if (existing) {
				existing.count += count;
				existing.lines = [...new Set([...existing.lines, ...c.lines])].sort((x, y) => x - y);
			} else {
				applied.push({
					token: entry.token,
					original: entry.original,
					category: entry.category,
					source: c.sources.join("+"),
					count,
					lines: c.lines,
				});
			}
		};

		// 1) Candidats MULTI-LIGNES (césures PDF) : remplacement sur le texte
		//    complet, en préservant le nombre de sauts de ligne pour ne pas
		//    décaler les numéros de lignes des autres candidats.
		let text = rawText;
		for (const c of approved.filter((c) => c.text.includes("\n"))) {
			const entry = tokenFor(vault, index, c.text, c.category, c.sources[0] ?? "manual");
			let count = 0;
			text = text.replace(boundaryRegex(c.text), (m) => {
				count++;
				return entry.token + "\n".repeat((m.match(/\n/g) ?? []).length);
			});
			record(entry, c, count);
		}

		// 2) Candidats mono-ligne : remplacement CIBLÉ par ligne.
		const lineArr = text.split("\n");
		for (const c of approved.filter((c) => !c.text.includes("\n"))) {
			const entry = tokenFor(vault, index, c.text, c.category, c.sources[0] ?? "manual");
			const re = boundaryRegex(c.text);
			let count = 0;
			for (const ln of c.lines) {
				const i = ln - 1;
				if (i < 0 || i >= lineArr.length) continue;
				lineArr[i] = lineArr[i].replace(re, () => {
					count++;
					return entry.token;
				});
			}
			record(entry, c, count);
		}
		return { text: lineArr.join("\n"), applied };
	}

	/* -------------------------- PDF → Markdown --------------------- */

	interface PdfResult {
		markdown: string;
		meta: Record<string, string>;
		pages: number;
		figures: number;
		scannedPages: number[];
		converter: string;
	}

	async function convertPdf(absPath: string, cwd: string, signal?: AbortSignal): Promise<PdfResult> {
		let pythonOk = false;
		try {
			const check = await pi.exec("python3", ["--version"], { signal });
			pythonOk = check.code === 0;
		} catch {
			pythonOk = false;
		}
		if (!pythonOk) {
			throw new Error(
				"Python 3 est requis pour traiter les PDF mais n'a pas été trouvé. " +
					"Installez-le : https://www.python.org/downloads/ " +
					"(macOS : `brew install python3`, Debian/Ubuntu : `sudo apt install python3`), " +
					"puis installez le convertisseur : `pip3 install pymupdf4llm`.",
			);
		}

		const dir = vaultDir(cwd);
		mkdirSync(dir, { recursive: true });
		const scriptPath = join(dir, "pdf_to_md.py");
		writeFileSync(scriptPath, PDF_SCRIPT, "utf8");

		const run = await pi.exec("python3", [scriptPath, absPath], { signal, cwd });
		if (run.code !== 0) {
			throw new Error(`Échec de la conversion PDF : ${run.stderr || run.stdout || "erreur inconnue"}`);
		}
		let parsed: any;
		try {
			parsed = JSON.parse(run.stdout.trim());
		} catch {
			throw new Error(`Sortie inattendue du convertisseur PDF : ${run.stdout.slice(0, 300)}`);
		}
		if (!parsed.ok) {
			if (parsed.error === "missing_dependency") {
				throw new Error(
					"Dépendance Python manquante pour la conversion PDF. " +
						"Installez-la avec : `pip3 install pymupdf4llm` (recommandé, Markdown de qualité) " +
						"ou au minimum `pip3 install pymupdf`.",
				);
			}
			throw new Error(`Conversion PDF impossible : ${parsed.error} ${parsed.detail ?? ""}`);
		}

		const scanned: number[] = parsed.scanned_pages ?? [];
		const pages: number = parsed.pages ?? 1;
		if (scanned.length > 0 && scanned.length / pages > 0.3) {
			throw new Error(
				`Ce PDF semble scanné (${scanned.length}/${pages} pages sans texte extractible : ` +
					`pages ${scanned.join(", ")}). Les PDF scannés ne sont pas gérés — ` +
					`le texte des images ne peut pas être anonymisé. Utilisez un PDF natif.`,
			);
		}

		return {
			markdown: parsed.markdown as string,
			meta: (parsed.meta ?? {}) as Record<string, string>,
			pages,
			figures: parsed.figures ?? 0,
			scannedPages: scanned,
			converter: parsed.converter ?? "pymupdf",
		};
	}

	/* ------------------------- Utilitaires ------------------------- */

	function resolvePath(p: string, cwd: string): string {
		const clean = p.trim().replace(/^@/, "");
		return isAbsolute(clean) ? clean : join(cwd, clean);
	}

	function anonOutputPath(inputAbs: string, wasPdf: boolean): string {
		const dir = dirname(inputAbs);
		const ext = wasPdf ? ".md" : extname(inputAbs) || ".txt";
		const base = basename(inputAbs, extname(inputAbs));
		return join(dir, `${base}.anon${ext}`);
	}

	function restoredOutputPath(inputAbs: string): string {
		const dir = dirname(inputAbs);
		const ext = extname(inputAbs) || ".txt";
		let base = basename(inputAbs, ext);
		base = base.replace(/\.anon$/, "");
		return join(dir, `${base}.restored${ext}`);
	}

	function deanonymizeText(
		text: string,
		vault: Vault,
	): { text: string; restored: number; unknown: string[] } {
		const map = new Map(vault.entries.map((e) => [e.token, e.original]));
		let restored = 0;
		const unknown = new Set<string>();
		const out = text.replace(TOKEN_RE, (m, id) => {
			const orig = map.get(`[[${id}]]`);
			if (orig !== undefined) {
				restored++;
				return orig;
			}
			unknown.add(`[[${id}]]`);
			return m;
		});
		return { text: out, restored, unknown: [...unknown] };
	}

	function countsByCategory(applied: AppliedEntry[]): Record<string, number> {
		const out: Record<string, number> = {};
		for (const a of applied) out[a.category] = (out[a.category] ?? 0) + a.count;
		return out;
	}

	/** Résumé SANS PII — c'est la seule chose qui part vers le LLM. */
	function safeSummary(
		applied: AppliedEntry[],
		detection: DetectionResult,
		reviewInfo: string,
		outputPath: string | undefined,
		pdfInfo?: PdfResult,
	): string {
		const total = applied.reduce((s, a) => s + a.count, 0);
		const lines: string[] = [];
		lines.push(`Anonymisation terminée : ${total} remplacement(s), ${applied.length} entité(s) distincte(s).`);
		const cats = countsByCategory(applied);
		if (Object.keys(cats).length > 0) {
			lines.push(
				"Par catégorie : " +
					Object.entries(cats)
						.map(([c, n]) => `${c}=${n}`)
						.join(", "),
			);
		}
		lines.push(`Revue : ${reviewInfo}.`);
		if (outputPath) lines.push(`Fichier anonymisé : ${outputPath}`);
		if (pdfInfo) {
			lines.push(
				`PDF converti localement (${pdfInfo.converter}) : ${pdfInfo.pages} page(s), ${pdfInfo.figures} figure(s) référencée(s).`,
			);
			if (Object.keys(pdfInfo.meta).length > 0) {
				lines.push(
					`⚠️ Métadonnées PDF détectées (${Object.keys(pdfInfo.meta).join(", ")}) — ` +
						`valeurs injectées dans le pipeline de masquage, non révélées ici.`,
				);
			}
			if (pdfInfo.scannedPages.length > 0) {
				lines.push(
					`⚠️ Pages avec peu de texte extractible (possibles scans) : ${pdfInfo.scannedPages.join(", ")} — à vérifier manuellement.`,
				);
			}
		}
		const uncertain = detection.candidates.filter((c) => !c.approved).length;
		if (uncertain > 0 && reviewInfo.startsWith("automatique")) {
			lines.push(
				`ℹ️ ${uncertain} candidat(s) incertain(s) non appliqué(s) (faux positifs probables du LLM local) — ` +
					`vérifiables via la revue interactive (/anonymize).`,
			);
		}
		lines.push(`Renfort IA locale : ${detection.ollamaStatus}. Audit : ${detection.auditStatus}.`);
		for (const w of detection.warnings) lines.push(`⚠️ ${w}`);
		lines.push(
			"Rappel : les correspondances sont dans .pi/anonymizer/vault.json (local uniquement). " +
				"Une revue humaine du fichier anonymisé est recommandée avant envoi au cloud.",
		);
		return lines.join("\n");
	}

	function fmtLines(lines: number[]): string {
		const shown = lines.slice(0, 5).map((l) => `L${l}`);
		return shown.join(",") + (lines.length > 5 ? `,… (${lines.length} lignes)` : "");
	}

	async function showMarkdown(ctx: any, md: string): Promise<void> {
		if (!ctx.hasUI) return;
		await ctx.ui.custom<void>((_tui: any, theme: any, _kb: any, done: (v: void) => void) => {
			const container = new Container();
			container.addChild(new DynamicBorder((s: string) => theme.fg("accent", s)));
			container.addChild(new Markdown(md, 1, 1, getMarkdownTheme()));
			container.addChild(new Text(theme.fg("dim", "— appuyez sur une touche pour continuer —"), 1, 0));
			container.addChild(new DynamicBorder((s: string) => theme.fg("accent", s)));
			return {
				render: (w: number) => container.render(w),
				invalidate: () => container.invalidate(),
				handleInput: (_data: string) => done(undefined),
			};
		});
	}

	/** Revue interactive par checkboxes. Retourne false si annulée. */
	async function reviewWithCheckboxes(
		ctx: any,
		docName: string,
		candidates: Candidate[],
	): Promise<boolean> {
		if (candidates.length === 0) return true;
		const items: CheckboxItem[] = candidates.map((c) => ({
			label: c.text.length > 40 ? c.text.slice(0, 40) + "…" : c.text,
			details: `${c.category} · ${c.sources.join("+")}${c.known ? " · déjà au vault" : ""} · ×${c.count} · ${fmtLines(c.lines)}`,
			checked: c.approved,
		}));
		const result = await ctx.ui.custom(
			(tui: any, theme: any, _kb: any, done: (r: boolean[] | null) => void) => {
				const list = new CheckboxList(
					`🔍 Revue d'anonymisation — ${docName} (cochez ce qui doit être masqué)`,
					items,
					theme,
					tui,
					done,
				);
				return {
					render: (w: number) => list.render(w),
					invalidate: () => list.invalidate(),
					handleInput: (d: string) => list.handleInput(d),
				};
			},
		);
		if (result === null || result === undefined) return false;
		for (let i = 0; i < candidates.length; i++) candidates[i].approved = result[i];
		return true;
	}

	/** Chargement d'un input (texte direct ou fichier, PDF converti au vol). */
	async function loadInput(
		params: { text?: string; path?: string },
		cwd: string,
		signal?: AbortSignal,
	): Promise<{
		text: string;
		inputAbs?: string;
		wasPdf: boolean;
		pdfInfo?: PdfResult;
		extraTerms: { text: string; category: Category; source: string }[];
	}> {
		if (params.text !== undefined && params.text !== "") {
			return { text: params.text, wasPdf: false, extraTerms: [] };
		}
		if (!params.path) throw new Error("Fournissez `path` (fichier) ou `text` (contenu direct).");
		const abs = resolvePath(params.path, cwd);
		if (!existsSync(abs)) throw new Error(`Fichier introuvable : ${abs}`);
		if (extname(abs).toLowerCase() === ".pdf") {
			const pdf = await convertPdf(abs, cwd, signal);
			const extra: { text: string; category: Category; source: string }[] = [];
			if (pdf.meta.author) extra.push({ text: pdf.meta.author, category: "PERSON", source: "pdf-meta" });
			for (const k of ["creator", "producer"] as const) {
				if (pdf.meta[k] && pdf.meta[k].length >= 4) {
					extra.push({ text: pdf.meta[k], category: "MISC", source: "pdf-meta" });
				}
			}
			return { text: pdf.markdown, inputAbs: abs, wasPdf: true, pdfInfo: pdf, extraTerms: extra };
		}
		return { text: readFileSync(abs, "utf8"), inputAbs: abs, wasPdf: false, extraTerms: [] };
	}

	/* ================================================================ */
	/* OUTIL : anonymize                                                */
	/* ================================================================ */

	pi.registerTool({
		name: "anonymize",
		label: "Anonymize",
		description:
			"Anonymise un document (texte, .md, .txt ou .pdf non scanné) en remplaçant les PII " +
			"(noms, emails, téléphones, IBAN, SIREN, adresses, dates de naissance, organisations…) " +
			"par des tokens réversibles [[PERSON_1]]. Détection multi-passes (regex + IA locale) puis " +
			"REVUE HUMAINE par checkboxes dans le terminal (l'utilisateur choisit ce qui est masqué). " +
			"La table de correspondance est stockée LOCALEMENT dans .pi/anonymizer/vault.json et n'est " +
			"jamais exposée. Retourne uniquement un résumé sans PII. " +
			"Utiliser `path` pour un fichier (écrit <nom>.anon.<ext>) ou `text` pour un extrait.",
		parameters: Type.Object({
			path: Type.Optional(Type.String({ description: "Chemin du fichier à anonymiser (PDF accepté si non scanné)" })),
			text: Type.Optional(Type.String({ description: "Texte à anonymiser directement (alternative à path)" })),
			output_path: Type.Optional(Type.String({ description: "Chemin de sortie personnalisé (optionnel)" })),
			interactive: Type.Optional(
				Type.Boolean({
					description: "Revue humaine par checkboxes avant écriture (défaut: true si terminal disponible)",
				}),
			),
		}),
		async execute(_toolCallId, params, signal, onUpdate, ctx) {
			const vault = loadVault(ctx.cwd);
			const progress = (msg: string) =>
				onUpdate?.({ content: [{ type: "text", text: msg }], details: { progress: msg } });

			const input = await loadInput(params, ctx.cwd, signal);
			const detection = await detectCandidates(input.text, vault, {
				signal,
				onProgress: progress,
				extraTerms: input.extraTerms,
			});

			// Revue humaine par checkboxes (si terminal disponible et non désactivée)
			const canReview = params.interactive !== false && ctx.hasUI && (ctx as any).mode === "tui";
			let reviewInfo = "automatique (tous les candidats approuvés — mode non interactif)";
			if (canReview) {
				progress("En attente de la revue humaine (checkboxes)…");
				const ok = await reviewWithCheckboxes(
					ctx,
					input.inputAbs ? basename(input.inputAbs) : "texte",
					detection.candidates,
				);
				if (!ok) {
					return {
						content: [{ type: "text", text: "Anonymisation annulée par l'utilisateur lors de la revue." }],
						details: { cancelled: true },
					};
				}
				const approved = detection.candidates.filter((c) => c.approved).length;
				reviewInfo = `humaine — ${approved}/${detection.candidates.length} candidat(s) approuvé(s)`;
			}

			const docName = input.inputAbs ? basename(input.inputAbs) : `texte-${Date.now()}`;
			saveReview(ctx.cwd, docName, detection.candidates);

			const { text: anonText, applied } = applyCandidates(input.text, vault, detection.candidates);
			saveVault(ctx.cwd, vault);

			let outputPath: string | undefined;
			if (input.inputAbs) {
				outputPath = params.output_path
					? resolvePath(params.output_path, ctx.cwd)
					: anonOutputPath(input.inputAbs, input.wasPdf);
				writeFileSync(outputPath, anonText, "utf8");
			}

			const summary = safeSummary(applied, detection, reviewInfo, outputPath, input.pdfInfo);
			const content: { type: "text"; text: string }[] = [{ type: "text", text: summary }];
			if (!input.inputAbs) {
				content.push({ type: "text", text: `--- TEXTE ANONYMISÉ ---\n${anonText}` });
			}
			return {
				content,
				details: {
					applied,
					candidates: detection.candidates,
					outputPath,
					totalReplacements: applied.reduce((s, a) => s + a.count, 0),
					ollamaStatus: detection.ollamaStatus,
					auditStatus: detection.auditStatus,
					warnings: detection.warnings,
				},
			};
		},
		renderCall(args: any, theme: any) {
			const target = args?.path ?? (args?.text ? `"${String(args.text).slice(0, 40)}…"` : "");
			return new Text(
				theme.fg("toolTitle", theme.bold("anonymize ")) + theme.fg("muted", target),
				0,
				0,
			);
		},
		renderResult(result: any, { expanded, isPartial }: any, theme: any) {
			if (isPartial) {
				const p = result?.details?.progress ?? "Anonymisation…";
				return new Text(theme.fg("warning", `⏳ ${p}`), 0, 0);
			}
			const d = result?.details ?? {};
			if (d.cancelled) return new Text(theme.fg("warning", "✗ Annulée lors de la revue"), 0, 0);
			let out = theme.fg(
				"success",
				`✓ ${d.totalReplacements ?? 0} remplacement(s), ${d.applied?.length ?? 0} entité(s)`,
			);
			if (d.outputPath) out += theme.fg("dim", ` → ${d.outputPath}`);
			if (expanded && Array.isArray(d.applied)) {
				for (const a of d.applied) {
					out +=
						"\n  " +
						theme.fg("dim", `${a.original} → ${a.token} (${a.source}, ×${a.count}, ${a.lines.map((l: number) => `L${l}`).slice(0, 5).join(",")})`);
				}
				out += "\n  " + theme.fg("dim", `Ollama: ${d.ollamaStatus} | Audit: ${d.auditStatus}`);
			}
			return new Text(out, 0, 0);
		},
	});

	/* ================================================================ */
	/* OUTIL : deanonymize                                              */
	/* ================================================================ */

	pi.registerTool({
		name: "deanonymize",
		label: "Deanonymize",
		description:
			"Restaure les valeurs originales dans un texte ou fichier contenant des tokens [[PERSON_1]] " +
			"(réponse d'un LLM cloud, document généré…). Le résultat est TOUJOURS écrit dans un fichier " +
			"local et n'est jamais renvoyé dans la conversation, pour éviter toute fuite de PII vers le LLM. " +
			"Utiliser `path` (écrit <nom>.restored.<ext>) ou `text` (écrit un fichier sous .pi/anonymizer/).",
		parameters: Type.Object({
			path: Type.Optional(Type.String({ description: "Fichier contenant des tokens à restaurer" })),
			text: Type.Optional(Type.String({ description: "Texte contenant des tokens (alternative à path)" })),
			output_path: Type.Optional(Type.String({ description: "Chemin de sortie personnalisé (optionnel)" })),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			const vault = loadVault(ctx.cwd);
			let text: string;
			let defaultOut: string;
			if (params.path) {
				const abs = resolvePath(params.path, ctx.cwd);
				if (!existsSync(abs)) throw new Error(`Fichier introuvable : ${abs}`);
				text = readFileSync(abs, "utf8");
				defaultOut = restoredOutputPath(abs);
			} else if (params.text) {
				text = params.text;
				const dir = vaultDir(ctx.cwd);
				mkdirSync(dir, { recursive: true });
				defaultOut = join(dir, `restored-${Date.now()}.md`);
			} else {
				throw new Error("Fournissez `path` ou `text`.");
			}

			const { text: restored, restored: count, unknown } = deanonymizeText(text, vault);
			const outputPath = params.output_path ? resolvePath(params.output_path, ctx.cwd) : defaultOut;
			writeFileSync(outputPath, restored, "utf8");

			const lines = [
				`Dé-anonymisation terminée : ${count} token(s) restauré(s).`,
				`Fichier restauré : ${outputPath}`,
				"Le contenu restauré n'est pas affiché ici pour protéger les données (il contient les vraies valeurs).",
			];
			if (unknown.length > 0) {
				lines.push(`⚠️ ${unknown.length} token(s) inconnu(s) du vault, laissés tels quels : ${unknown.join(", ")}`);
			}
			return {
				content: [{ type: "text", text: lines.join("\n") }],
				details: { outputPath, restored: count, unknown },
			};
		},
		renderCall(args: any, theme: any) {
			const target = args?.path ?? (args?.text ? `"${String(args.text).slice(0, 40)}…"` : "");
			return new Text(
				theme.fg("toolTitle", theme.bold("deanonymize ")) + theme.fg("muted", target),
				0,
				0,
			);
		},
		renderResult(result: any, { isPartial }: any, theme: any) {
			if (isPartial) return new Text(theme.fg("warning", "⏳ Restauration…"), 0, 0);
			const d = result?.details ?? {};
			let out = theme.fg("success", `✓ ${d.restored ?? 0} token(s) restauré(s)`);
			if (d.outputPath) out += theme.fg("dim", ` → ${d.outputPath}`);
			if (Array.isArray(d.unknown) && d.unknown.length > 0) {
				out += "\n" + theme.fg("warning", `⚠ tokens inconnus : ${d.unknown.join(", ")}`);
			}
			return new Text(out, 0, 0);
		},
	});

	/* ================================================================ */
	/* OUTIL : anonymizer_config                                        */
	/* ================================================================ */

	pi.registerTool({
		name: "anonymizer_config",
		label: "Anonymizer Config",
		description:
			"Configure l'anonymiseur via la conversation : ajouter/retirer des termes personnalisés à masquer " +
			"(noms d'entreprises, références machines, n° de série…), régler Ollama (modèle, URL, activation, " +
			"nombre de passes NER), activer/désactiver la passe d'audit et les variantes de noms, ou lister " +
			"l'état du vault (les valeurs originales ne sont PAS révélées — l'utilisateur peut les voir avec /vault).",
		parameters: Type.Object({
			action: StringEnum(["get", "add_term", "remove_term", "set_config", "list_vault"] as const),
			term: Type.Optional(Type.String({ description: "Terme à ajouter/retirer du dictionnaire" })),
			category: Type.Optional(
				StringEnum(["PERSON", "ORG", "PRODUCT", "ADDRESS", "ID", "MISC"] as const),
			),
			ollama_model: Type.Optional(Type.String()),
			ollama_url: Type.Optional(Type.String()),
			ollama_enabled: Type.Optional(Type.Boolean()),
			ner_passes: Type.Optional(Type.Number({ description: "Nombre de passes NER (1 à 5, défaut 3)" })),
			audit_enabled: Type.Optional(Type.Boolean()),
			variants_enabled: Type.Optional(Type.Boolean()),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			const vault = loadVault(ctx.cwd);
			const catMap: Record<string, Category> = {
				PERSON: "PERSON",
				ORG: "ORG",
				PRODUCT: "ID",
				ADDRESS: "ADDRESS",
				ID: "ID",
				MISC: "MISC",
			};

			let message: string;
			switch (params.action) {
				case "add_term": {
					if (!params.term) throw new Error("`term` est requis pour add_term.");
					const category = catMap[params.category ?? "MISC"] ?? "MISC";
					if (vault.dictionary.some((d) => d.term.toLowerCase() === params.term!.toLowerCase())) {
						message = `"${params.term}" est déjà dans le dictionnaire.`;
					} else {
						vault.dictionary.push({ term: params.term, category });
						saveVault(ctx.cwd, vault);
						message = `Terme ajouté au dictionnaire : "${params.term}" (${category}). Il sera masqué à chaque anonymisation.`;
					}
					break;
				}
				case "remove_term": {
					if (!params.term) throw new Error("`term` est requis pour remove_term.");
					const before = vault.dictionary.length;
					vault.dictionary = vault.dictionary.filter(
						(d) => d.term.toLowerCase() !== params.term!.toLowerCase(),
					);
					saveVault(ctx.cwd, vault);
					message =
						vault.dictionary.length < before
							? `Terme retiré du dictionnaire : "${params.term}".`
							: `"${params.term}" n'était pas dans le dictionnaire.`;
					break;
				}
				case "set_config": {
					if (params.ollama_model !== undefined) vault.config.ollamaModel = params.ollama_model;
					if (params.ollama_url !== undefined) vault.config.ollamaUrl = params.ollama_url;
					if (params.ollama_enabled !== undefined) vault.config.ollamaEnabled = params.ollama_enabled;
					if (params.ner_passes !== undefined)
						vault.config.nerPasses = Math.max(1, Math.min(5, Math.round(params.ner_passes)));
					if (params.audit_enabled !== undefined) vault.config.auditEnabled = params.audit_enabled;
					if (params.variants_enabled !== undefined)
						vault.config.variantsEnabled = params.variants_enabled;
					saveVault(ctx.cwd, vault);
					message = `Configuration mise à jour : ${JSON.stringify(vault.config)}`;
					break;
				}
				case "list_vault": {
					const cats: Record<string, number> = {};
					for (const e of vault.entries) cats[e.category] = (cats[e.category] ?? 0) + 1;
					message = [
						`Vault : ${vault.entries.length} entité(s) — ${
							Object.entries(cats)
								.map(([c, n]) => `${c}=${n}`)
								.join(", ") || "vide"
						}.`,
						`Tokens : ${vault.entries.map((e) => e.token).join(", ") || "aucun"}.`,
						`Dictionnaire : ${vault.dictionary.map((d) => `"${d.term}" (${d.category})`).join(", ") || "vide"}.`,
						"Les valeurs originales ne sont pas révélées ici (protection PII). L'utilisateur peut les consulter avec /vault.",
					].join("\n");
					break;
				}
				default: {
					message = `Configuration actuelle : ${JSON.stringify(vault.config)}. Dictionnaire : ${vault.dictionary.length} terme(s). Vault : ${vault.entries.length} entité(s).`;
				}
			}
			return {
				content: [{ type: "text", text: message }],
				details: { action: params.action, config: vault.config },
			};
		},
		renderCall(args: any, theme: any) {
			return new Text(
				theme.fg("toolTitle", theme.bold("anonymizer_config ")) +
					theme.fg("muted", `${args?.action ?? ""}${args?.term ? ` "${args.term}"` : ""}`),
				0,
				0,
			);
		},
	});

	/* ================================================================ */
	/* COMMANDE : /anonymize — flux interactif complet                  */
	/* ================================================================ */

	pi.registerCommand("anonymize", {
		description: "Anonymiser un fichier avec revue par checkboxes : /anonymize <fichier>",
		handler: async (args: string, ctx: any) => {
			if (!ctx.hasUI) {
				ctx.ui.notify("Cette commande nécessite le mode interactif.", "error");
				return;
			}
			let path = args?.trim();
			if (!path) {
				path = (await ctx.ui.input("Fichier à anonymiser :", "docs/manuel.pdf")) ?? "";
			}
			if (!path) return;

			const vault = loadVault(ctx.cwd);
			try {
				ctx.ui.notify("Lecture et détection multi-passes en cours…", "info");
				const input = await loadInput({ path }, ctx.cwd);
				const detection = await detectCandidates(input.text, vault, {
					onProgress: (m) => ctx.ui.notify(m, "info"),
					extraTerms: input.extraTerms,
				});
				const docName = input.inputAbs ? basename(input.inputAbs) : basename(path);

				if (detection.candidates.length === 0) {
					ctx.ui.notify("Aucun candidat détecté — rien à anonymiser.", "warning");
					return;
				}
				for (const w of detection.warnings) ctx.ui.notify(w, "warning");

				// Boucle de revue : checkboxes + menu
				for (;;) {
					const ok = await reviewWithCheckboxes(ctx, docName, detection.candidates);
					if (!ok) {
						ctx.ui.notify("Anonymisation annulée — rien n'a été écrit.", "warning");
						return;
					}
					// Aperçu sur une copie (le vault n'est modifié qu'à l'écriture finale)
					const vaultPreview = loadVault(ctx.cwd);
					const preview = applyCandidates(input.text, vaultPreview, detection.candidates);
					const approved = detection.candidates.filter((c) => c.approved).length;

					const choice = await ctx.ui.select(
						`${approved}/${detection.candidates.length} candidat(s) approuvé(s) — ${preview.applied.reduce((s, a) => s + a.count, 0)} remplacement(s). Que faire ?`,
						[
							"✅ Écrire le fichier anonymisé",
							"➕ Ajouter un terme manqué",
							"👁 Aperçu du document anonymisé",
							"↩ Revenir aux checkboxes",
							"❌ Annuler",
						],
					);
					if (!choice || choice.startsWith("❌")) {
						ctx.ui.notify("Anonymisation annulée — rien n'a été écrit.", "warning");
						return;
					}
					if (choice.startsWith("↩")) continue;
					if (choice.startsWith("➕")) {
						const term = await ctx.ui.input("Terme à masquer :", "ex: usine de Grenoble");
						if (term?.trim()) {
							const cat = (await ctx.ui.select("Catégorie :", [
								"PERSON",
								"ORG",
								"ADDRESS",
								"ID",
								"MISC",
							])) as Category | undefined;
							const lines = input.text.split("\n");
							const map = new Map(detection.candidates.map((c) => [c.text.toLowerCase(), c]));
							const add = makeAddCandidate(map, lines, input.text);
							add(term.trim(), cat ?? "MISC", "manual");
							detection.candidates = [...map.values()].sort(
								(a, b) => a.category.localeCompare(b.category) || (a.lines[0] ?? 0) - (b.lines[0] ?? 0),
							);
							if (map.has(term.trim().toLowerCase())) {
								vault.dictionary.push({ term: term.trim(), category: cat ?? "MISC" });
								ctx.ui.notify(`"${term.trim()}" ajouté (mémorisé pour les prochains documents).`, "info");
							} else {
								ctx.ui.notify(`"${term.trim()}" introuvable dans le document — non ajouté.`, "warning");
							}
						}
						continue;
					}
					if (choice.startsWith("👁")) {
						const previewText = preview.text.split("\n").slice(0, 80).join("\n");
						await showMarkdown(ctx, "```\n" + previewText + "\n```\n\n_(80 premières lignes)_");
						continue;
					}
					break; // ✅ Écrire
				}

				// Application définitive (met à jour le vault) + écriture
				const { text: anonText, applied } = applyCandidates(input.text, vault, detection.candidates);
				saveReview(ctx.cwd, docName, detection.candidates);
				const inputAbs = input.inputAbs ?? resolvePath(path, ctx.cwd);
				const defaultOut = anonOutputPath(inputAbs, input.wasPdf);
				const outPath = (await ctx.ui.input("Chemin de sortie :", defaultOut)) || defaultOut;
				const outAbs = resolvePath(outPath, ctx.cwd);
				writeFileSync(outAbs, anonText, "utf8");
				saveVault(ctx.cwd, vault);
				ctx.ui.notify(
					`✓ Écrit : ${outAbs} — ${applied.reduce((s, a) => s + a.count, 0)} remplacement(s). ` +
						`Correspondances dans .pi/anonymizer/vault.json (local).`,
					"info",
				);
			} catch (err) {
				ctx.ui.notify(err instanceof Error ? err.message : String(err), "error");
			}
		},
	});

	/* ================================================================ */
	/* COMMANDE : /deanonymize                                          */
	/* ================================================================ */

	pi.registerCommand("deanonymize", {
		description: "Restaurer les originaux dans un fichier : /deanonymize <fichier>",
		handler: async (args: string, ctx: any) => {
			if (!ctx.hasUI) {
				ctx.ui.notify("Cette commande nécessite le mode interactif.", "error");
				return;
			}
			let path = args?.trim();
			if (!path) {
				path = (await ctx.ui.input("Fichier à restaurer :", "reponse.anon.md")) ?? "";
			}
			if (!path) return;

			const vault = loadVault(ctx.cwd);
			const abs = resolvePath(path, ctx.cwd);
			if (!existsSync(abs)) {
				ctx.ui.notify(`Fichier introuvable : ${abs}`, "error");
				return;
			}
			const { text: restored, restored: count, unknown } = deanonymizeText(
				readFileSync(abs, "utf8"),
				vault,
			);
			if (count === 0 && unknown.length === 0) {
				ctx.ui.notify("Aucun token [[…]] trouvé dans ce fichier.", "warning");
				return;
			}
			let msg = `${count} token(s) seront restaurés avec les vraies valeurs.`;
			if (unknown.length > 0) msg += ` ⚠️ ${unknown.length} token(s) inconnus du vault : ${unknown.join(", ")}.`;
			const ok = await ctx.ui.confirm("Restaurer ?", msg);
			if (!ok) {
				ctx.ui.notify("Restauration annulée.", "warning");
				return;
			}
			const defaultOut = restoredOutputPath(abs);
			const outPath = (await ctx.ui.input("Chemin de sortie :", defaultOut)) || defaultOut;
			const outAbs = resolvePath(outPath, ctx.cwd);
			writeFileSync(outAbs, restored, "utf8");
			ctx.ui.notify(`✓ Fichier restauré : ${outAbs} (contient des PII — ne pas envoyer au cloud).`, "info");
		},
	});

	/* ================================================================ */
	/* COMMANDE : /vault — inspection locale (originaux visibles)       */
	/* ================================================================ */

	pi.registerCommand("vault", {
		description: "Inspecter le coffre d'anonymisation (affichage local uniquement)",
		handler: async (_args: string, ctx: any) => {
			if (!ctx.hasUI) {
				ctx.ui.notify("Cette commande nécessite le mode interactif.", "error");
				return;
			}
			const vault = loadVault(ctx.cwd);
			const esc = (s: string) => s.replace(/\|/g, "\\|");
			const md = [
				"## 🔐 Coffre d'anonymisation (local — jamais envoyé au LLM)",
				"",
				`**${vault.entries.length} entité(s)** · Dictionnaire : ${vault.dictionary.length} terme(s)`,
				"",
				vault.entries.length > 0
					? [
							"| Token | Original | Catégorie | Variantes | Source |",
							"|---|---|---|---|---|",
							...vault.entries.map(
								(e) =>
									`| \`${e.token}\` | ${esc(e.original)} | ${e.category} | ${esc(e.variants.join(", ")) || "—"} | ${e.source} |`,
							),
						].join("\n")
					: "_Vault vide._",
				"",
				"### Dictionnaire personnalisé",
				vault.dictionary.length > 0
					? vault.dictionary.map((d) => `- **${esc(d.term)}** (${d.category})`).join("\n")
					: "_Vide — dites à l'agent « ajoute X comme organisation à masquer »._",
				"",
				"### Configuration",
				"```json",
				JSON.stringify(vault.config, null, 2),
				"```",
			].join("\n");
			await showMarkdown(ctx, md);
		},
	});
}
