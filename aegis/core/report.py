"""Turn findings into the three things a person reads: a summary, a fix plan, a change report."""
from aegis.core.findings import not_checked, to_fix

ICON = {"pass": "OK ", "fail": "FIX", "warn": "LOOK", "unknown": "??", "info": "--"}
URGENCY = {
    "critical": "Fix today",
    "high": "Fix this week",
    "medium": "Fix this month",
    "low": "When convenient",
    "info": "For your information",
}


def summary(result):
    f = result["findings"]
    todo = to_fix(f)
    nc = not_checked(f)
    lines = [
        "AEGIS %s check — %s" % (result["part"], result["target"]),
        "Score %d/100 · %d to fix or look at · %d could not be checked" % (result["score"], len(todo), len(nc)),
        "",
    ]
    order = {"fail": 0, "warn": 1, "unknown": 2, "pass": 3, "info": 4}
    from aegis.core.findings import SEV_RANK
    for x in sorted(f, key=lambda x: (order[x["status"]], SEV_RANK[x["severity"]])):
        lines.append("  [%-4s] %-8s %s — %s" % (ICON[x["status"]], x["severity"].upper(), x["title"], x["detail"]))
    lines += ["", "Next: `aegis plan` for step-by-step fixes in order of urgency."]
    if nc:
        lines.append("Items marked ?? were NOT checked. They are not passes; the plan says how to check them.")
    return "\n".join(lines)


APPLY_CAN = ("files.keyperms", "files.keys.open", "files.keys.git", "files.worldwrite")


def plan(result):
    """A Markdown fix plan: most urgent first, steps, and how to confirm each fix."""
    todo = to_fix(result["findings"])
    nc = not_checked(result["findings"])
    out = ["# AEGIS fix plan — %s (%s)" % (result["target"], result["part"]), "",
           "Made %s. Score %d/100. Nothing has been changed on your system: this is a plan for you to follow." % (
               result["when"], result["score"]), ""]
    if result.get("attestation"):
        out += ["Ownership: %s" % result["attestation"], ""]
    if result.get("part") == "host" and any(f["id"] in APPLY_CAN for f in todo):
        out += ["AEGIS can make some of these changes for you, with undo: run `aegis apply` to see which "
                "(it changes nothing until you pick and type yes).", ""]
    if not todo:
        out += ["Nothing to fix. Run `aegis watch` from time to time to catch changes.", ""]
    for i, f in enumerate(todo, 1):
        out += ["## %d. %s — %s" % (i, f["title"], URGENCY[f["severity"]]), "",
                "**Found:** %s" % f["detail"], ""]
        if f["why"]:
            out += ["**Why it matters:** %s" % f["why"], ""]
        if f["steps"]:
            out.append("**How to fix:**")
            out += ["%d. %s" % (j, s) for j, s in enumerate(f["steps"], 1)]
            out.append("")
        if f["verify"]:
            out += ["**Check it worked:** %s" % f["verify"], ""]
        if not f["reversible"]:
            out += ["**Careful:** this change is hard to undo or can lock you out. Keep a second way in "
                    "(another open session, or physical access) until you have confirmed it works.", ""]
    if nc:
        out += ["## Not checked", "",
                "AEGIS could not check these. They are **not** passes.", ""]
        for f in nc:
            out.append("- **%s** — %s" % (f["title"], f["detail"].rstrip(".") + "."))
            if f["why"]:
                out.append("  - Why it matters: %s" % f["why"])
            if f["steps"]:
                out.append("  - How to check: %s" % f["steps"][0])
        out.append("")
    out += ["## Stay safe afterwards", "",
            "- Re-run `aegis check` after fixing. When you are happy, `aegis baseline` saves it as your starting point.",
            "- Run `aegis watch` monthly: it shows new problems and what you fixed. `aegis schedule` shows how to "
            "make that happen on its own.",
            "- Keep automatic updates on. Most break-ins use flaws that already have a fix.",
            "- If you think you have been hacked: `aegis hacked` prints a one-page card of what to do, in order.", ""]
    return "\n".join(out)


def changes(d, since="last time"):
    lines = []
    for label, key in (("New problems", "new_problems"), ("Fixed since " + since, "fixed"),
                       ("Could not be checked this time (it could before)", "now_unchecked"),
                       ("Still open", "still_open")):
        items = d.get(key, [])
        if key == "now_unchecked" and not items:
            continue
        lines.append("%s: %d" % (label, len(items)))
        for f in items:
            lines.append("  - %s — %s" % (f["title"], f["detail"]))
    return "\n".join(lines)
