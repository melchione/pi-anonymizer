# 🔐 Anonymizer — recettes

# Lancer Pi avec l'extension anonymizer (test rapide sans installation)
anonymizer:
    pi -e extensions/anonymizer.ts

# Banc de test complet sur un document (ex: just test "contrat.pdf")
test doc:
    bun test-anonymizer.ts "{{doc}}"

# Installer l'extension dans le projet courant (auto-chargée par pi)
install:
    mkdir -p .pi/extensions
    cp extensions/anonymizer.ts .pi/extensions/

# Installer l'extension globalement (tous les projets)
install-global:
    mkdir -p ~/.pi/agent/extensions
    cp extensions/anonymizer.ts ~/.pi/agent/extensions/

# Nettoyer les artefacts de test (vault, fichiers anon/restored)
clean:
    rm -rf .pi/anonymizer
    rm -f *.anon.md *.restored.md
