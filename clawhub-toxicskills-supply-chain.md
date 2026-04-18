---
description: Detect malicious agent skills from ClawHub using ToxicSkills IOCs and known threat-actor signatures (ClawHavoc campaign)
allowed-tools: Bash, Grep, Glob, Read, WebFetch, WebSearch
---

Run the `clawhub-toxicskills-supply-chain` skill to audit installed agent skills for known malicious patterns, threat-actor signatures, and supply chain compromise indicators identified in the Snyk ToxicSkills research.

Provide the path to your skills directory, or leave blank to auto-discover across standard load paths.

$ARGUMENTS
