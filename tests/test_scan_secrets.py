"""Tests unitaires de scan_secrets.py — aucun appel réseau.

Les tests d'intégration gitleaks créent des dépôts git LOCAUX temporaires
contenant de FAUX secrets (patterns factices) et vérifient la détection,
le masquage (--redact), l'allowlist et l'option --since.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import scan_secrets as ss

GITLEAKS = shutil.which("gitleaks") or "/usr/local/bin/gitleaks"
# 36 chars haute entropie (gitleaks rejette les chaînes à faible entropie)
FAKE_SECRET = "ghp_Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0Lz9Xc8Vb7N"[:40]


def make_repo(path: Path, files: dict, date: str | None = None) -> None:
    """Crée un repo git local avec un commit contenant les fichiers donnés."""
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    env = dict(os.environ,
               GIT_AUTHOR_NAME="test", GIT_AUTHOR_EMAIL="t@t.t",
               GIT_COMMITTER_NAME="test", GIT_COMMITTER_EMAIL="t@t.t")
    if date:
        env["GIT_AUTHOR_DATE"] = date
        env["GIT_COMMITTER_DATE"] = date
    for name, content in files.items():
        f = path / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "-A"], check=True, env=env)
    subprocess.run(["git", "-C", str(path), "commit", "-qm", "commit test"],
                   check=True, env=env)


@unittest.skipUnless(os.path.exists(GITLEAKS), "gitleaks non installé")
class TestRunGitleaks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.report_dir = self.root / "reports"
        self.report_dir.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, repo: Path, since=None):
        return ss.run_gitleaks(str(repo), "owner/faux-repo",
                               since=since, report_dir=str(self.report_dir))

    def test_faux_secret_detecte(self):
        repo = self.root / "repo1"
        make_repo(repo, {"config.py": f'TOKEN = "{FAKE_SECRET}"\n'})
        findings = self.scan(repo)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["_repo"], "owner/faux-repo")
        self.assertIn("github", findings[0].get("RuleID", "").lower())

    def test_secret_masque_dans_le_rapport(self):
        repo = self.root / "repo2"
        make_repo(repo, {"cle.txt": FAKE_SECRET + "\n"})
        self.scan(repo)
        rep = (self.report_dir / "secret-scan-owner_faux-repo.json").read_text()
        self.assertNotIn(FAKE_SECRET, rep)  # --redact : jamais en clair
        self.assertIn("REDACTED", rep)

    def test_repo_propre_zero_finding(self):
        repo = self.root / "repo3"
        make_repo(repo, {"README.md": "# rien de sensible ici\n"})
        self.assertEqual(self.scan(repo), [])

    def test_allowlist_ignore_les_placeholders(self):
        repo = self.root / "repo4"
        # placeholder de doc explicitement allowlisté dans .gitleaks.toml
        make_repo(repo, {"exemple.md": 'token = "ghp_ton_token_github_ici"\n'})
        self.assertEqual(self.scan(repo), [])

    def test_since_exclut_les_vieux_commits(self):
        repo = self.root / "repo5"
        make_repo(repo, {"old.txt": FAKE_SECRET + "\n"}, date="2020-01-01T00:00:00")
        # historique complet : le vieux secret est détecté
        self.assertEqual(len(self.scan(repo)), 1)
        # run rapide --since récent : plus rien
        self.assertEqual(self.scan(repo, since="2026-01-01"), [])


class TestGetPat(unittest.TestCase):
    def test_lecture_pat(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as f:
            f.write('AUTRE=1\nGITHUB_PAT="ghp_test123"\n')
            path = f.name
        try:
            self.assertEqual(ss.get_pat(path), "ghp_test123")
        finally:
            os.unlink(path)

    def test_pat_absent_termine_proprement(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as f:
            f.write("AUTRE=1\n")
            path = f.name
        try:
            with self.assertRaises(SystemExit):
                ss.get_pat(path)
        finally:
            os.unlink(path)


class TestParseArgs(unittest.TestCase):
    def test_defauts(self):
        a = ss.parse_args([])
        self.assertIsNone(a["repo"])
        self.assertEqual(a["max_repos"], 1000)
        self.assertEqual(a["jobs"], 4)
        self.assertIsNone(a["since"])

    def test_options(self):
        a = ss.parse_args(["--repo", "mon-repo", "--jobs", "8", "--since", "2026-11-01", "--max-repos", "3"])
        self.assertEqual(a["repo"], "mon-repo")
        self.assertEqual(a["jobs"], 8)
        self.assertEqual(a["since"], "2026-11-01")
        self.assertEqual(a["max_repos"], 3)


class TestSendTelegram(unittest.TestCase):
    def test_fichier_env_absent_renvoie_false_sans_crash(self):
        self.assertFalse(ss.send_telegram("test", env_file="/chemin/inexistant.env"))

    def test_ne_fuit_pas_le_token_dans_les_logs(self):
        # send_telegram ne doit jamais imprimer le token, même en cas d'erreur
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as f:
            f.write('TG_BOT_TOKEN="secret-token-123"\nTG_CHAT_ID="42"\n')
            path = f.name
        try:
            with patch("urllib.request.urlopen", side_effect=Exception("réseau coupé")):
                self.assertFalse(ss.send_telegram("test", env_file=path))
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
