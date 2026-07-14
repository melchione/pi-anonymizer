# 🔐 Anonymizer — Anonymisation réversible de documents pour LLM cloud

Extension [Pi](https://github.com/badlogic/pi-mono) qui **pseudonymise vos documents en local** avant de les envoyer à un LLM cloud (Claude, GPT, Gemini…), puis **restaure les vraies valeurs** dans les réponses. Les données sensibles ne quittent jamais votre machine.

```
document.pdf / .md / .txt
        │
        ▼  conversion PDF locale (Python) + détection multi-passes
   ┌─────────────────────────────────────────────┐
   │ regex FR (email, tél, IBAN, SIREN, adresse, │
   │ n° sécu, date de naissance) + formats       │
   │ (WhatsApp) + dictionnaire + IA locale       │
   │ (Ollama, 3 passes NER + passe d'audit)      │
   └─────────────────────────────────────────────┘
        │
        ▼  REVUE HUMAINE par checkboxes dans le terminal
document.anon.md          ← sûr pour le cloud : [[PERSON_1]], [[ORG_2]]…
        │                    .pi/anonymizer/vault.json = table locale (gitignorée)
        ▼  envoi à Claude Code / Codex / ChatGPT… (traduction, analyse…)
réponse.md
        │
        ▼  /deanonymize
réponse.restored.md       ← vraies valeurs restaurées (NE PAS renvoyer au cloud)
```

## Garanties de conception

- ✅ Les valeurs originales ne sont **jamais** transmises au LLM : les outils ne retournent que des résumés (compteurs, tokens, chemins).
- ✅ La table de correspondance (`.pi/anonymizer/vault.json`) est **locale** et ajoutée automatiquement au `.gitignore`.
- ✅ Détection IA **100% locale** (Ollama sur `localhost`) — dégradation propre si Ollama est éteint (couches regex/dictionnaire seules + avertissement).
- ✅ Tokens **cohérents entre documents** : « Marie Jeanne Dupont » = `[[PERSON_1]]` partout, y compris ses variantes (« Dupont », « J. Dupont »).
- ⚠️ **Aucun système automatique n'est exhaustif à 100%** : la revue humaine par checkboxes fait partie du pipeline. Pour les documents ultra-critiques, relisez le fichier `.anon` avant envoi.

## 🚀 Démarrage rapide (30 secondes)

```bash
# 1. Copier l'extension dans votre projet existant (un seul fichier suffit)
mkdir -p mon-projet/.pi/extensions
cp extensions/anonymizer.ts mon-projet/.pi/extensions/

# 2. Lancer pi dans le projet
cd mon-projet
pi          # au 1er lancement, pi demande de « faire confiance » au projet → oui

# 3. Anonymiser (revue par checkboxes, puis écriture)
/anonymize docs/contrat.pdf
```

Résultat : le fichier anonymisé est créé **à côté de l'original**, qui reste intact :

```
mon-projet/
├── docs/
│   ├── contrat.pdf          ← original (intact, à ne pas envoyer au cloud)
│   └── contrat.anon.md      ← ✅ créé à côté, prêt pour le cloud
└── .pi/anonymizer/          ← vault créé automatiquement + gitignoré
```

À savoir :

- **Extension de sortie** : un PDF donne un `.anon.md` (converti en Markdown) ; un `.txt`/`.md` garde son extension (`rapport.txt` → `rapport.anon.txt`). Le chemin de sortie est proposé pré-rempli et modifiable avant écriture.
- **Rien n'est écrit sans votre validation** : détection → checkboxes → menu → écriture.
- **Le retour** : sauvez la réponse du LLM cloud dans le projet, puis `/deanonymize reponse.md` → `reponse.restored.md` à côté.
- **Le vault est par projet** : tous les documents du même projet partagent les mêmes tokens (« Jean Marc » = `[[PERSON_1]]` partout), et vos termes ajoutés à la main sont mémorisés pour les prochains documents.

## Prérequis

| Composant | Obligatoire ? | Installation |
|---|---|---|
| [Pi](https://github.com/badlogic/pi-mono) | ✅ oui | `npm install -g @earendil-works/pi-coding-agent` |
| Python 3 | Pour les **PDF** uniquement | macOS : `brew install python3` · Debian/Ubuntu : `sudo apt install python3` |
| `pymupdf4llm` | Pour les **PDF** uniquement | `pip3 install pymupdf4llm` |
| [Ollama](https://ollama.com) + un modèle | Recommandé (détection des noms) | `ollama pull llama3.1` puis `ollama serve` |

> 📄 **PDF : uniquement les PDF natifs (non scannés).** Si plus de 30 % des pages sont sans texte extractible, l'outil refuse avec un message explicite (le texte des images ne peut pas être anonymisé). Si Python 3 manque, un message vous demande de l'installer.

## Installation dans un projet existant

L'anonymiseur tient dans **un seul fichier** : `extensions/anonymizer.ts`.

### Option A — extension du projet (recommandé)

Copiez le fichier dans le dossier `.pi/extensions/` du projet où vous travaillez (celui que vous ouvrez avec Claude Code, Codex, Pi… — par ex. la racine de votre repo) :

```bash
mkdir -p /chemin/vers/mon-projet/.pi/extensions
cp extensions/anonymizer.ts /chemin/vers/mon-projet/.pi/extensions/
```

Puis lancez `pi` dans ce projet : l'extension est **chargée automatiquement** (après confirmation de confiance au premier lancement). Rechargeable à chaud avec `/reload`.

### Option B — installation globale (disponible dans tous vos projets)

```bash
mkdir -p ~/.pi/agent/extensions
cp extensions/anonymizer.ts ~/.pi/agent/extensions/
```

### Option C — test ponctuel sans installation

```bash
pi -e /chemin/vers/anonymizer.ts
```

## Utilisation avec Claude Code ou Codex

Claude Code et Codex ne peuvent pas charger d'extension Pi — mais le flux est simple : **Pi sert de sas d'anonymisation**, dans le même dossier de projet.

1. **Anonymiser** (dans un terminal, à la racine du projet) :
   ```bash
   pi
   /anonymize contrat.pdf        # → revue par checkboxes → contrat.anon.md
   ```
2. **Travailler avec le LLM cloud** : ouvrez Claude Code / Codex / ChatGPT et donnez-lui **uniquement** le fichier `.anon.md` (« traduis contrat.anon.md en anglais », etc.). Les tokens `[[PERSON_1]]` survivent très bien à la traduction/reformulation. Sauvegardez la réponse, ex. `traduction.md`.
3. **Restaurer** :
   ```bash
   pi
   /deanonymize traduction.md    # → traduction.restored.md avec les vraies valeurs
   ```

> 🚫 Ne partagez **jamais** avec un outil cloud : `.pi/anonymizer/` (le coffre), les fichiers `.restored.*`, ni le document original.

## Commandes (usage direct, sans passer par l'agent)

| Commande | Rôle |
|---|---|
| `/anonymize <fichier>` | Détection multi-passes → **revue par checkboxes** → écrit `<nom>.anon.<ext>` |
| `/deanonymize <fichier>` | Restaure les originaux → écrit `<nom>.restored.<ext>` (avec confirmation) |
| `/vault` | Inspecter le coffre : tokens ↔ originaux, dictionnaire, configuration |

### La revue par checkboxes

Chaque candidat affiche : le texte détecté, sa **catégorie**, ses **sources** (`regex`, `format`, `dictionary`, `llm#1..3`, `audit`, `vault`), le **nombre d'occurrences** et les **numéros de lignes** (`L12,L45`).

- `↑` `↓` naviguer · `espace` cocher/décocher · `a` tout · `entrée` valider · `échap` annuler
- Les candidats **sûrs** (regex, dictionnaire, vault…) sont pré-cochés.
- Les candidats **incertains** (proposés par le LLM local dans une seule passe, en minuscules) sont pré-**dé**cochés — à vous de décider.
- Le menu suivant permet d'**ajouter un terme manqué** (mémorisé pour les prochains documents), de **prévisualiser** le résultat, ou de revenir aux checkboxes.

## Pilotage par le chat (outils exposés à l'agent)

Dans une session `pi`, parlez naturellement — l'agent utilise les outils `anonymize`, `deanonymize` et `anonymizer_config` :

- « *Anonymise le fichier manuel.pdf* » → lance la détection + revue par checkboxes
- « *Ajoute la société Acme et la machine XR-500 à la liste des termes à masquer* »
- « *Passe le nombre de passes NER à 5* » · « *Utilise le modèle qwen2.5-coder:7b* » · « *Désactive Ollama* »
- « *Qu'y a-t-il dans le vault ?* » (l'agent ne voit que les tokens, jamais les originaux)

## Configuration (`.pi/anonymizer/vault.json` → `config`)

| Clé | Défaut | Description |
|---|---|---|
| `ollamaUrl` | `http://localhost:11434` | Serveur Ollama local |
| `ollamaModel` | `llama3.1` | Modèle pour le NER et l'audit |
| `ollamaEnabled` | `true` | Renfort IA locale on/off |
| `nerPasses` | `3` | Passes NER (1–5) : prompts et températures variés pour maximiser la couverture |
| `auditEnabled` | `true` | Seconde passe « auditeur » sur le texte anonymisé |
| `variantsEnabled` | `true` | Variantes automatiques des noms (« Dupont », « J. Dupont »…) |

## Ce qui est détecté

- **Déterministe (regex)** : emails, téléphones (FR + internationaux), IBAN, IPv4, n° sécurité sociale FR, **SIREN/SIRET/RCS**, **adresses postales FR** (y compris coupées par une césure PDF), **dates/lieux de naissance**, URLs
- **Formats structurés** : expéditeurs WhatsApp (exports iOS et Android) — 100 % déterministe
- **Dictionnaire personnalisé** : vos termes métier (sociétés, machines, références…)
- **IA locale multi-passes** : noms de personnes, organisations, adresses non structurées
- **Métadonnées PDF** : auteur/créateur extraits et injectés dans le masquage

## Fichiers produits

```
mon-projet/
├── contrat.pdf                  # original (ne pas envoyer au cloud)
├── contrat.anon.md              # ✅ sûr pour le cloud
├── traduction.restored.md       # 🚫 contient des PII
└── .pi/
    ├── extensions/anonymizer.ts
    └── anonymizer/              # gitignoré automatiquement
        ├── vault.json           # table tokens ↔ originaux + config + dictionnaire
        ├── reviews/<doc>.json   # trace des candidats (sources, lignes, décisions)
        └── pdf_to_md.py         # convertisseur PDF (généré)
```

## Tests

Un banc de test complet (`test-anonymizer.ts`) exécute les vrais outils sur un document et vérifie : absence de fuite dans le fichier anonymisé **et** dans ce qui est envoyé au LLM, aller-retour anonymisation/restauration sans perte, gitignore, dictionnaire.

```bash
just test "mon-document.pdf"
# ou : bun test-anonymizer.ts "mon-document.pdf"
```

> Le harnais requiert les packages de Pi ; des liens symboliques vers l'installation globale suffisent (voir `node_modules/` de ce repo).

## Limites connues

- PDF **scannés non gérés** (pas d'OCR) — refus explicite.
- L'exhaustivité dépend du modèle Ollama pour les entités non structurées : la **revue humaine reste le filet de sécurité**.
- Les informations *indirectement* identifiantes (« le directeur de l'usine de Grenoble ») ne peuvent être détectées que par vous — utilisez « ➕ Ajouter un terme manqué ».
