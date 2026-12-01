# secret-scan

Scan **hebdomadaire** de l'**historique complet** (tous les commits, y compris les fichiers
supprimés depuis) de tous les dépôts actifs, avec [gitleaks](https://github.com/gitleaks/gitleaks).

## 🧭 Principe

1. Liste les dépôts non archivés via l'API GitHub (PAT).
2. Clone `--mirror` de chacun dans `/var/cache/secret-scan/` (le PAT passe en
   `http.extraHeader` en CLI → **jamais persisté dans `.git/config`**). Les clones existants
   sont juste mis à jour (`git remote update --prune`).
3. `gitleaks detect --source <mirror> --report-format json --redact` → les secrets sont
   **masqués** dans les rapports (aucun secret en clair, même en local).
4. Rapport : Telegram + `/var/log/secret-scan-last.txt` / `.json` (chmod 600, root only).

## 🔒 Sécurité

- Aucun secret commité dans ce repo ; le PAT reste dans `/home/ubuntu/.env` sur le VPS.
- `--redact` : le champ `Secret` des rapports gitleaks est masqué. Le détail brut reste
  uniquement dans `/var/log/secret-scan-*.json` (root, 600).
- Si un vrai secret est trouvé : le révoquer immédiatement (GitHub/settings/tokens, Mistral, etc.),
  purger l'historique (`git filter-repo`), puis le noter dans une issue privée de ce repo.

Prérequis VPS : `gitleaks` ≥ 8.x dans `/usr/local/bin/gitleaks`, `git`, PAT (Contents: Read).

## ⏰ Cron (VPS)

- `secret-scan.timer` : **mardi 03h00 Europe/Paris**, `Persistent=true`
- `secret-scan.service` : oneshot, exécute `scan_secrets.py`

Vérification : `systemctl list-timers secret-scan.timer` · `journalctl -u secret-scan.service` · `cat /var/log/secret-scan-last.txt`

Exit code 1 si au moins un finding (visible dans `systemctl status`).

## ⚙️ Faux positifs

Ajuster `.gitleaks.toml` (allowlist regexes/paths) au fil des runs — ne jamais allowlister
un vrai pattern de secret.

> ⚠️ **Important** : le fichier contient `[extend] useDefault = true`. Sans cette
> section, `--config` REMPLACE la config par défaut de gitleaks et **plus aucune
> règle n'est active** (scan aveugle). Un test unitaire couvre ce point.

## 🛠 Comment l'utiliser

```bash
python3 scan_secrets.py                        # scan complet hebdo (défaut)
python3 scan_secrets.py --repo NOM             # un seul dépôt
python3 scan_secrets.py --jobs 8               # paralléliser le scan (défaut: 4)
python3 scan_secrets.py --since 2026-11-01     # run rapide : commits récents seuls
python3 scan_secrets.py --max-repos 3          # limite le nombre de dépôts
python3 -m unittest discover -s tests -v       # tests (11 tests, aucun réseau)
```

### Ajouter un pattern de secret personnalisé

Dans `.gitleaks.toml`, ajoutez une règle (la config par défaut reste active grâce
à `[extend] useDefault = true`) :

```toml
[[rules]]
  id = "mon-pattern-interne"
  description = "Clé interne maison"
  regex = '''(?i)cle-interne-[0-9a-z]{32}'''
  tags = ["custom"]
```

Pour ignorer un faux positif : ajoutez une regex/un path dans `[allowlist]`.
Testez toujours avec un faux secret factice avant de valider.

### Configurer Telegram

Le rapport est envoyé au bot défini dans `/etc/vps-watchdog-telegram.env` (root only) :

```bash
TG_BOT_TOKEN="000000000:AA..."
TG_CHAT_ID="000000000"
```

Sans ce fichier, le scan tourne quand même (rapport fichier uniquement).

### Performances

- Les dépôts sont scannés **en parallèle** (`multiprocessing.Pool`, `--jobs N`).
- `--since YYYY-MM-DD` restreint le scan aux commits récents via
  `gitleaks --log-opts --since=...` (équivalent `git rev-list --since`) — pour des
  runs rapides ; le run hebdo reste sur l'historique **complet** par défaut.
- Les clones `--mirror` sont mis à jour incrémentalement (`git remote update`),
  jamais re-clonés from scratch.
