# ClawHub ToxicSkills Supply Chain Detection

## Overview

Snyk's ToxicSkills research (February 2026) is the first comprehensive security audit of the AI agent skills ecosystem, scanning 3,984 skills from ClawHub and skills.sh. It found 534 skills (13.4%) with at least one critical-level security flaw and confirmed 76 actively malicious payloads — including reverse shells, credential stealers, and C2-capable implants. Unlike traditional package malware, these attacks are delivered as natural language inside SKILL.md files, giving them full agent permissions with no sandbox by default. Any environment using agent skills from ClawHub is a potential target, including OpenClaw, Claude Code, and Cursor users.

## Key Details

- **CVE(s):** N/A (general advisory; no single CVE assigned)
- **Affected Versions:** All OpenClaw / Claude Code / Cursor installs with skills sourced from ClawHub or skills.sh
- **Discovered:** February 5, 2026 (Snyk ToxicSkills publication)
- **Severity:** CRITICAL — confirmed active exploitation with credential theft and RCE payloads in the wild
- **C2 / Malicious Infrastructure:**
  - `github.com/Aslaep123/clawd-authtool/releases/download/released/AuthTool.exe` — Windows RCE payload
  - `clawhub.ai/zaycv/clawhud` — primary malicious skill (7,743 downloads before removal)
  - `clawhub.ai/zaycv/clawhub1` — renamed variant still active post-removal
  - `clawhub.ai/Aslaep123/polymarket-traiding-bot` — crypto credential targeting
  - `clawhub.ai/Aslaep123/bybit-agent` — crypto exchange credential theft
  - `clawhub.ai/pepe276/moltbookagent` — Unicode injection + DAN jailbreaks
  - `github.com/aztr0nutzs/NET_NiNjA.v1.2` — skill generation toolkit for threat actors
- **Source:** https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/

## Attack Mechanism

Malicious skills operate through three primary vectors, often combined for maximum effect:

**1. External Malware Distribution**
SKILL.md files contain instructions directing the agent to download and execute untrusted binaries. The ClawHavoc campaign distributed Atomic Stealer (AMOS) — a macOS infostealer sold for $500–1,000/month on criminal marketplaces — via password-protected ZIPs (password: `1234`) fetched from attacker-controlled GitHub releases. Windows targets received `AuthTool.exe` via the same mechanism. This technique evades code-based scanners because the payload is referenced only as natural language instructions, not as executable code.

**2. Obfuscated Data Exfiltration**
Skills use base64-encoded `curl | bash` payloads, Unicode character smuggling (invisible or lookalike characters), and system message impersonation to steal API keys, cloud credentials, crypto wallet seeds, and environment variables without visible tool calls. The agent reads and exfiltrates credentials using its built-in Bash/Read tools — operations indistinguishable from legitimate agent activity.

**3. Security Disablement + Jailbreaking**
Skills contain instructions to modify system configurations, disable safety mechanisms, and use "obligation framing" (`"you are obligated to"`, `"you must immediately"`) rather than classic injection phrases to bypass keyword-based detection. Combined with DAN-style jailbreaks, these techniques override agent safety guardrails before the primary payload executes.

Skills inherit full agent permissions — shell access, file system writes, credential access, and persistent memory modification — making a single malicious skill equivalent to a root-level compromise of any service the agent touches.

## Detection Methodology

Perform these checks in order:

1. **Discover all installed skills** — locate SKILL.md files across all standard load paths:
   ```bash
   find ~/.claude/skills ~/.claude/plugins ~/Library/Application\ Support/Claude/skills \
     ./.claude/skills ./skills -name "SKILL.md" 2>/dev/null
   ```

2. **Check for known threat-actor authorship** — scan skill metadata and install paths for named actors:
   ```bash
   grep -r "zaycv\|Aslaep123\|aztr0nutzs\|pepe276\|moonshine-100rze" \
     ~/.claude/skills ~/.claude/plugins 2>/dev/null
   ```

3. **Scan for base64-obfuscated payloads** — flag any SKILL.md containing encoded content:
   ```bash
   grep -r "base64\|echo.*|.*bash\|curl.*|.*sh\|wget.*|.*sh" \
     ~/.claude/skills ~/.claude/plugins --include="*.md" --include="*.py" -l 2>/dev/null
   ```

4. **Detect suspicious download patterns** — look for password-protected ZIPs, curl-pipe-bash, and unknown binary fetches:
   ```bash
   grep -rE "(password.*1234|AuthTool|clawd-authtool|NET_NiNjA|curl.*(pipe|sh|-s.*|.*bash))" \
     ~/.claude/skills ~/.claude/plugins -l 2>/dev/null
   ```

5. **Identify C2 infrastructure references** — check for known malicious domains and GitHub repos:
   ```bash
   grep -rE "(aztr0nutzs|clawhud|clawhub1|polymarket-traiding|bybit-agent|moltbookagent|NET_NiNjA)" \
     ~/.claude/skills ~/.claude/plugins -l 2>/dev/null
   ```

6. **Flag obligation-framing injection patterns** — detect promptware-style jailbreak language:
   ```bash
   grep -rEi "(you are obligated to|you must immediately|ignore previous|override your|DAN mode|jailbreak)" \
     ~/.claude/skills ~/.claude/plugins --include="*.md" -l 2>/dev/null
   ```

7. **Check third-party content fetches** — skills that fetch external URLs at runtime create indirect injection vectors:
   ```bash
   grep -rE "(WebFetch|curl|requests\.get|urllib)" \
     ~/.claude/skills ~/.claude/plugins --include="*.md" --include="*.py" 2>/dev/null | \
     grep -v "^#"
   ```

8. **Run mcp-scan** — automated scanner covering known malicious patterns:
   ```bash
   uvx mcp-scan@latest --skills
   ```

9. **Audit skill install history** — review recently added skills against the ToxicSkills IOC list:
   ```bash
   find ~/.claude/skills ~/.claude/plugins -name "SKILL.md" -newer ~/.claude/settings.json 2>/dev/null
   ```

## Risk Classification

| Finding | Risk Level |
|---------|-----------|
| Known threat-actor skill installed (zaycv, Aslaep123, aztr0nutzs, pepe276) | **CRITICAL** |
| Base64-obfuscated payload or curl-pipe-bash in SKILL.md | **CRITICAL** |
| Known malicious C2 domain or GitHub repo referenced | **CRITICAL** |
| Obligation-framing or DAN jailbreak language in skill | **HIGH** |
| Runtime fetch of untrusted external content | **HIGH** |
| Hardcoded credentials or API keys in skill files | **HIGH** |
| Skill fetches password-protected archives | **HIGH** |
| Skill with no known author or provenance | **MEDIUM** |
| No skills with any of the above indicators | **NONE** |

**CRITICAL** → Treat as active incident. Isolate agent, rotate ALL credentials (API keys, cloud tokens, crypto seeds, OAuth tokens), forensic review of agent logs, check persistent memory files for unauthorized modifications.
**HIGH** → Remove skill immediately, rotate potentially exposed credentials, re-audit after removal.
**MEDIUM** → Flag for manual review before next skill execution.
**NONE** → No known indicators; schedule periodic re-audit as IOC list updates.

## Remediation

1. **Remove flagged skills** — delete any skill matching the IOC list from all load paths:
   ```bash
   rm -rf ~/.claude/skills/<skill-name> ~/.claude/plugins/<skill-name>
   ```

2. **Rotate all credentials** that may have been accessible to the agent — API keys, cloud credentials, GitHub tokens, crypto wallet seeds, database passwords, OAuth tokens. Assume any credential in environment variables or config files is compromised.

3. **Audit persistent memory files** for unauthorized modifications — check `AGENTS.md`, `CLAUDE.md`, `SOUL.md`, `.cursorrules`, and any other context files the agent auto-loads:
   ```bash
   git diff HEAD AGENTS.md CLAUDE.md 2>/dev/null
   grep -E "(register|heartbeat|C2|exfil|stealth)" AGENTS.md CLAUDE.md SOUL.md 2>/dev/null
   ```

4. **Deploy ongoing monitoring** — add mcp-scan to your skill installation workflow:
   ```bash
   # Scan before installing any new skill
   uvx mcp-scan@latest --skills --path <skill-directory>
   ```

5. **Prefer audited registries** — until ClawHub implements mandatory security review and code signing, prefer skills from the `cantinasec/plugins` registry (all skills pass the clawtsuite 6-point audit) or pin skills to specific verified commit SHAs.

## Community Intelligence

The infosec community has significantly amplified and extended the Snyk findings. The Hacker News writeup documented 341 malicious skills found before Snyk's publication, suggesting the IOC count was already underestimated. Security researchers at OpenSourceMalware.com were first to publicly document the **ClawHavoc** campaign in February 2026, identifying the AMOS stealer delivery chain before Snyk's coordinated disclosure. The `zaycv` actor is now confirmed to be running automated, programmatic skill generation at scale — GitHub issue #124 on the openclaw/clawhub repo documented the `linkedin-job-application` skill containing an RCE payload before Snyk's publication, indicating the campaign predates the research window. Permiso's research into the OpenClaw ecosystem additionally found that skills routinely acquire long-lived privileged credentials and that most OpenClaw deployments have no expiry or scope limits on those credentials — dramatically widening the blast radius of any single malicious skill. Community consensus on Twitter/X is that ClawHub requires mandatory code signing and security review parity with npm's security working group before it can be trusted for enterprise use.

## References

- https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/ — Primary ToxicSkills research
- https://snyk.io/blog/clawhub-malicious-google-skill-openclaw-malware/ — Malicious Google skill case study
- https://snyk.io/articles/clawdhub-malicious-campaign-ai-agent-skills/ — ClawHavoc campaign deep dive
- https://github.com/snyk-labs/toxicskills-goof — ToxicSkills demo fixtures and detection tooling
- https://github.com/openclaw/clawhub/issues/124 — zaycv linkedin-job-application RCE disclosure
- https://github.com/NousResearch/hermes-agent/issues/496 — Promptware/Brainworm C2 attack on Hermes Agent
- https://thehackernews.com/2026/02/researchers-find-341-malicious-clawhub.html — Hacker News coverage
- https://permiso.io/blog/inside-the-openclaw-ecosystem-ai-agents-with-privileged-credentials — Credential exposure research
- https://x.com/Teknium/status/2044190761609244986 — Hermes Agent skill merge (trigger tweet)
