# Documentation & Workflow TODOs

Tracked follow-up items surfaced during TRR reviews.

## 1. Dedicated TRR for ServiceNow Server-Side Script Execution

- **Goal**: Author a standalone ServiceNow TRR covering arbitrary server-side Glide JavaScript execution vectors referenced across multiple techniques (e.g., MDSec's ServiceNow research):
  - Background Scripts (`POST /sys.scripts.do`)
  - Fix Scripts (`sys_script_fix`)
  - Scheduled Script Executions (`sysauto_script`)
  - Business Rules (`sys_script`), Script Includes (`sys_script_include`), and UI Actions
  - Report / encoded-query `javascript:` filter evaluations and other indirect evaluation sinks
- **Follow-up links**: Once assigned a local TRR ID, link `TRR013EE1.SNOW.J` (and any other dependent TRRs such as `TRR8C35E7.SNOW.B`) directly to the new TRR, keeping each downstream TRR focused only on its technique-specific impact and observability.

## 2. Obsidian Vault Organization & Cross-Linking Exploration

- **Goal**: Explore adopting an Obsidian-compatible workspace layout to organize and cross-link TRRs, cross-cutting prerequisite techniques, platform telemetry references (`docs/platforms/`), and defensive controls (`controls/`).
- **Design questions to resolve**:
  - Link format: How to balance Obsidian wikilinks (`[[...]]`) vs. standard Markdown relative/reference-style links so `tools/trr_lint.py` and GitHub rendering both stay clean.
  - Metadata: Whether YAML frontmatter/properties or Obsidian Bases (`.base`) views can replace or complement `research/index.json` without breaking existing tooling.
  - Upstream compatibility: How `tools/stage_upstream.py` should strip or rewrite Obsidian-only syntax, frontmatter, and local cross-repo links when generating PR bundles for `tired-labs/techniques` and `redcanaryco/atomic-red-team`.

## 3. Retroactive Style Guide Alignment Across TRR Branches

- **Goal**: Audit and update existing ServiceNow TRR branches against [`docs/TRR-STYLE-GUIDE.md`](TRR-STYLE-GUIDE.md) to:
  - Clean up DDM nodes (drop generic `output_length` and unexplained parentheticals; use `No Native Telemetry` with empty `properties` instead of listing absent tables).
  - Deduplicate platform-wide telemetry descriptions and opt-in debug flag prose into `docs/platforms/servicenow.md`, `controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md`, and `controls/servicenow/INGESTION.md`.
  - Replace negative telemetry prose (*"produce zero entries in..."*) with a `### Telemetry Coverage Summary` table under `## Procedures`.
  - Reference the planned script-execution TRR where server-side script execution is reused.
- **Branches to review**:
  - `snow-t1018`
  - `snow-t1053`
  - `snow-t1069-003`
  - `snow-t1087-004`
  - `snow-t1098-003`
  - `snow-t1136-003`
  - `snow-t1526`
  - `snow-t1546`
  - `snow-t1552`
  - `snow-t1556-009`
  - `snow-t1685`

## 4. Target Platform Expansion: Cloudflare (`cf`) Defense & TRR Coverage

- **Goal**: Add **Cloudflare** (`cf`, registered in [`platforms.json`](../platforms.json) with `upstream_registered: false`) as a target platform to research, test, and defend — producing a platform telemetry reference (`docs/platforms/cloudflare.md`), empirically grounded TRRs + Atomic Red Team validation tests, and preventive/detective controls (`controls/cloudflare/`).
- **Motivating Case Study**: Eyal Sela's *"The Death of TTPs"* presentation (`[00:44:10]`–`[00:48:34]`), documenting an autonomous AI-driven intrusion where a leaked **Cloudflare Global API Key** found on a staging server enabled full control-plane takeover and rapid adaptive evasion against Blue Team containment.
- **Priority Control-Plane Abuse Vectors & Candidate TRRs**:
  1. **Edge Adversary-in-the-Middle (AiTM) via Cloudflare Workers + KV** (`T1557` / `T1539` / `T1556`): Deploying a Worker bound to application routes to intercept admin login traffic in transit, capturing cleartext passwords and session cookies into a Cloudflare Workers KV store.
  2. **DNS / MX Record Hijacking for Account Takeover** (`T1098` / `T1114` / `T1565.002`): Modifying domain `MX` records via the Cloudflare DNS API to intercept inbound mail, triggering self-service password resets for admin accounts, and capturing reset links.
  3. **WAF & Zone Defense Impairment / Rule Precedence Evasion** (`T1562.007`): Disabling edge protections (e.g., Browser Integrity Check), adding WAF `Skip` rules for attacker IPs, and inserting higher-precedence `Allow`/`Skip` rules above defender-added IP block rules.
  4. **Cloudflare Tunnel (`cloudflared`) Expansion & Zone-Control Bypass** (`T1572` / `T1090` / `T1133`): Creating additional tunnels or exposing additional internal origin assets via existing Tunnel infrastructure, and routing through tunnels to bypass zone-level defenses (such as *Under Attack* mode) and reach origins directly.
  5. **Over-Privileged Credential Abuse & Persistence** (`T1552` / `T1078.004`): Abuse of deprecated account-wide **Global API Keys** (especially leaked via non-production/staging servers) and control-plane persistence mechanisms (secondary API tokens, account member invites/role changes).
- **Planned Platform & Controls Deliverables**:
  - `docs/platforms/cloudflare.md`: Architecture, control-plane API surfaces (Workers, KV, DNS, WAF/Rulesets, Tunnels, Access/Zero Trust, Account/Tokens), native telemetry sources (Audit Logs v1/v2, Logpush, Workers/Tunnel logs), retention caveats, and safe lab/ART conventions.
  - `controls/cloudflare/`: Hardening guidance (eliminating Global API Keys in favor of least-privilege, IP-restricted, short-TTL Scoped API Tokens; staging-to-prod credential isolation; dual-control/IaC drift protection for DNS/WAF/Workers/Tunnels; IR eviction playbook ensuring root Cloudflare API key/token revocation alongside app/password rotation) plus Audit Log ingestion and high-signal detection rules.
- **Reference Transcript Excerpt** (*Eyal Sela, "The Death of TTPs"*):

<details>
<summary>Expand transcript excerpt ([00:44:10]–[00:48:34])</summary>

> [00:44:10] Okay, another case. This is really crazy, and it's a company we've talked with, and they said that's exactly what happened.
>
> [00:44:19] Okay, so…
>
> [00:44:21] somehow, the AI found, a staging server, and on that staging server, it found a Cloudflare Global API key. This is now deprecated and should not be used, because it has very, very, very, permissive
>
> [00:44:37] it gives the attacker very permissive access to the Cloudflare account, and it could control everything in that account.
>
> [00:44:46] Now, that's a question for you. You want to get RC or admin access to a website, and you control Cloudflare entirely. What do you do? You can shout if you have an idea.
>
> [00:45:04] No one?
>
> [00:45:08] Just, just shout.
>
> [00:45:13] Okay.
>
> [00:45:15] So I'll show you what the AI decided to do again.
>
> [00:45:18] No human intervention all by itself.
>
> [00:45:21] It created a attacker in the middle worker.
>
> [00:45:26] That read all the traffic to the website.
>
> [00:45:29] And when it saw a logging to the admin panel, it would take the passwords and store them aside in a KV store, in a key-value store.
>
> [00:45:41] So it got clear text credentials and the session cookies.
>
> [00:45:45] it hijacked the mail service, it literally changed the MX records of that company.
>
> [00:45:54] And then it sent a reset password email through the admin interface,
>
> [00:46:01] Link in the admin interface, and catch that email.
>
> [00:46:05] And reset the passwords. And it achieved real, passwords that way.
>
> [00:46:10] It also used
>
> [00:46:13] tunneling that that company was using with Cloudflare, and added more tunnels in, more assets, that it could attack from the outside through the tunnel.
>
> [00:46:26] And it turned off the fences to the website, so it can attack it without the browser check, and added a skip rule for its IP in the web application firewall.
>
> [00:46:41] Okay.
>
> [00:46:43] Defender detected the attack.
>
> [00:46:47] So we deleted the stolen admin account.
>
> [00:46:50] And the AI detected, it noticed that Blue Team is starting to defend.
>
> [00:46:57] So it took, access with a captured session from… it had from previously.
>
> [00:47:05] Blue Team deleted the capture account.
>
> [00:47:09] The AI triggered reset for… reset for three admins, and again, achieved access.
>
> [00:47:19] the attacker blacklisted the attacker's IP. The AI is noticing this and thinking and reasoning about it.
>
> [00:47:28] And there I added a new rule.
>
> [00:47:31] that came above that block rule to allow its rule, its access from that IP.
>
> [00:47:39] It then noticed that the zone is being set to under attack, so it used the tunneling to go behind it.
>
> [00:47:47] And attack sources, directly.
>
> [00:47:52] The, the company removed From its website, the production.
>
> [00:47:58] The self-service, reset, so you cannot click and reset.
>
> [00:48:04] And the AI used another access it has that can change passwords for other users with the session it already had, so it can, again, achieve its access, or sustain it.
>
> [00:48:18] At that point, The blue team redeployed the website, rotated all passwords, and in addition.
>
> [00:48:26] they pulled the original, staging, and most importantly, they revoked their Cloudflare key.
>
> [00:48:34] And at that point, the AI lost all its access and could not achieve any more access to this website. Let's give it to Blue Team.

</details>
