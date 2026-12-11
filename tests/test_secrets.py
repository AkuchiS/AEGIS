"""Every key pattern is tested with an obviously FAKE key, built at runtime so no key-shaped
string sits in this file for scanners to trip over."""
import random
import string
import unittest

from aegis.core import secrets

rnd = random.Random(7)


def r(n, chars=string.ascii_letters + string.digits):
    return "".join(rnd.choice(chars) for _ in range(n))


FAKES = {
    "anthropic": "sk-" + "ant-api03-" + r(93, string.ascii_letters + string.digits + "_-"),
    "openai": "sk-" + "proj-" + r(60, string.ascii_letters + string.digits + "_-"),
    "openai_legacy": "sk-" + r(48),
    "github": "gh" + "p_" + r(36),
    "github_fine": "github_" + "pat_" + r(82, string.ascii_letters + string.digits + "_"),
    "aws": "AK" + "IA" + r(16, string.ascii_uppercase + string.digits),
    "google": "AI" + "za" + r(35, string.ascii_letters + string.digits + "_-"),
    "slack": "xo" + "xb-" + r(30, string.ascii_letters + string.digits + "-"),
    "stripe": "sk_" + "live_" + r(30),
    "telegram": "123456789" + ":AA" + r(33, string.ascii_letters + string.digits + "_-"),
    "huggingface": "h" + "f_" + r(34),
    "npm": "np" + "m_" + r(36),
    "private_key": "-----BEGIN OPENSSH " + "PRIVATE KEY-----",
    "jwt": "ey" + "J" + r(30) + ".ey" + "J" + r(40) + "." + r(43, string.ascii_letters + string.digits + "_-"),
}


class TestPatterns(unittest.TestCase):
    def test_every_kind_is_found(self):
        for kind, fake in FAKES.items():
            with self.subTest(kind=kind):
                kinds = [k for k, _ in secrets.find("config: " + fake + " end")]
                self.assertIn(kind, kinds)

    def test_anthropic_not_reported_as_openai(self):
        kinds = [k for k, _ in secrets.find(FAKES["anthropic"])]
        self.assertNotIn("openai_legacy", kinds)

    def test_named_assignment(self):
        self.assertIn("named", [k for k, _ in secrets.find("CLOUDFLARE_API_TOKEN=" + r(40))])

    def test_value_is_never_returned(self):
        fake = FAKES["github"]
        out = repr(secrets.find(fake))
        self.assertNotIn(fake, out)


class TestNoFalseAlarms(unittest.TestCase):
    CLEAN = [
        "API_KEY=your_api_key_here",
        "OPENAI_API_KEY=${OPENAI_API_KEY}",
        "password: changeme",
        "token = os.environ['TOKEN']",
        "SECRET_KEY=xxxxxxxxxxxxxxxxxxxxxxxx",
        "api_key_path=/home/me/.config/app/key.json",
        "token_url=https://example.com/oauth/token",
        "secret_hash=" + r(40),
        "auth_token_file=credentials.json",
        "Just some prose about tokens and secrets.",
        "sk-" + "x" * 40,
    ]

    def test_clean_text(self):
        for t in self.CLEAN:
            with self.subTest(text=t[:30]):
                self.assertEqual(secrets.find(t), [])


if __name__ == "__main__":
    unittest.main()
