# Changelog

## 0.1.0 — 2026-12-11 (not yet released)

First version of the AEGIS umbrella.

- **Core:** one finding format with a "could not check" state, one tested list of key shapes
  (Anthropic, OpenAI, GitHub classic and fine-grained, AWS, Google, Slack, Stripe, Telegram,
  Hugging Face, npm, private keys, JWT/Supabase, plus named assignments), fix plans ordered by
  urgency, and `watch` (what changed since last time).
- **Host:** macOS and Linux checks. These replace `aegis-community` and fix its false passes on
  macOS, its wrong SSH defaults and its passing of folder names to a shell.
- **Web:** passive, ownership-confirmed check of one website: TLS, headers, cookies, forms,
  mixed content, outside scripts, security.txt, SPF and DMARC.
