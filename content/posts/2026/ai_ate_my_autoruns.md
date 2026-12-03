---
areas: ["AI"]
layout: post
title: "AI Ate My Autoruns"
date: 2026-12-02
tags: [DFIR,AI,Velociraptor,Threat Hunting]
showTags: true
summary: How velociraptor-skills uses VQL to reduce a fleet-wide Windows Autoruns hunt before AI review and trace suspicious entries back to their source.
originalUrl: "https://labs.infoguard.ch/posts/ai_ate_my_autoruns/"
---

> This is a local backup. Read the original article on [InfoGuard Labs](https://labs.infoguard.ch/posts/ai_ate_my_autoruns/).

Recently I’ve had a few discussions about AI hunt performance and token optimisation. Sysinternals Autoruns lists Windows autostart entries from run keys, services, scheduled tasks and many other locations. At 1,200 entries per host, a hunt across 5,000 hosts produces about six million records. Autoruns records can be verbose, and many entries repeat across hosts. At this scale, that’s a great opportunity for optimisation.

In [AI Ate My Velociraptor](/posts/2026/ai_ate_my_velociraptor/), I introduced [velociraptor-skills](https://github.com/ig-labs/velociraptor-skills) and its harness, vraptor. This time I’ll use an Autoruns hunt to show how I’ve optimised `velociraptor-skills` for AI review.

## Question to evidence

A hunt can start with a direct request like “Please run an Autoruns hunt” or a broader question like “Are there any suspicious persistence entries across these Windows systems?”

[velociraptor-artifact-selection](https://github.com/ig-labs/velociraptor-skills/blob/main/skills/velociraptor-artifact-selection/SKILL.md) queries [`artifact_definitions()`](https://docs.velociraptor.app/vql_reference/server/artifact_definitions/) on the connected server to discover available artifacts, including custom ones. The vraptor harness uses their descriptions, parameters and source VQL alongside curated guidance to select an artifact and its fields. Autoruns covers a broad range of Windows persistence. A question about run keys, services or scheduled tasks may only need a dedicated artifact.

[velociraptor-hunting](https://github.com/ig-labs/velociraptor-skills/blob/main/skills/velociraptor-hunting/SKILL.md) can reuse an existing hunt when its results cover the question. This lets us apply new filters or investigate another lead without collecting the same data again. The same principle applies to individual hosts. Collect fresh data when the existing results lack the evidence you need or you want to check the current state.

## Selecting fields for analysis

Choosing which fields and format to send to AI for analysis can make a big difference to token use. For example, across 100,000 Autoruns rows, one unnecessary field means 100,000 extra values for the model to read. There is also a consideration that if we send each row as a JSON object, we also repeat that field name and associated tokens 100,000 times.

For general hunts and individual machine collections, velociraptor-skills uses shared [artifact profiles](https://github.com/ig-labs/velociraptor-skills/blob/main/src/vraptor/resources/preferred-artifacts.json) to select relevant fields. These define fields for AI review, stacking and supporting context. They also define normalisation and filtering options. An artifact can have several stack views, depending on the hunting question.

## Prefilter in VQL

If the same service entry appears on 1,000 hosts, sending the raw results makes the model read the same command 1,000 times. The [server-side VQL query](https://github.com/ig-labs/velociraptor-skills/blob/main/src/vraptor/resources/autoruns/regex-review-dedup-first.vql) groups those records before AI review. A different launch argument or signer creates a separate group. The original records remain on the server for follow-up.

1. [**Input filtering**](https://github.com/ig-labs/velociraptor-skills/blob/main/src/vraptor/resources/autoruns/regex-review-dedup-first.vql#L9-L32) The query keeps enabled entries with an image path or launch string and drops rows marked “File not found”.
2. [**Stacking logic**](https://github.com/ig-labs/velociraptor-skills/blob/main/src/vraptor/resources/autoruns/regex-review-dedup-first.vql#L33-L67) The query normalises paths and signer text, then groups on `Category`, `ImagePath`, `LaunchString` and `Signer`. Each occurrence increments `TotalRows` before deduplication, and the server keeps a bounded sample of hostnames for follow-up.
3. [**Exclusion logic**](https://github.com/ig-labs/velociraptor-skills/blob/main/src/vraptor/resources/autoruns/regex-review-dedup-first.vql#L69-L79) By default, the query skips a group when its `TotalRows` count exceeds 20. The cutoff is configurable. The query then checks the remaining groups against GoldenDB, a SQLite database of reviewed Autoruns exclusion rules, and excludes matching groups.
4. [**Output fields**](https://github.com/ig-labs/velociraptor-skills/blob/main/src/vraptor/resources/autoruns/regex-review-dedup-first.vql#L80-L86) The query returns one stack row per retained group, including `TotalRows` and `ExampleHosts`. A final `summary` row reports source, exclusion and residual counts.

{{< figure src="/posts/2026/ai_ate_my_autoruns/autoruns-vql-prefilter.png" link="/posts/2026/ai_ate_my_autoruns/autoruns-vql-prefilter.png" alt="VQL prefilter counts. Of 229,154 source records, the prevalence cutoff excluded 199,801 and GoldenDB matched 2,267. AI reviewed 1,233 groups representing 2,445 retained records." width="760" >}}

## GoldenDB as a reusable filter

Velociraptor deploys GoldenDB as **`Autoruns.GoldenDB`** through its tools infrastructure. To exclude an entry, a single rule must match the category, image path, launch string and signer. Each field uses a case-insensitive regular expression. Anchor the pattern when it should match the whole field. An unanchored pattern can match part of a longer value and exclude an entry you intended to review.

This synthetic service entry illustrates how a rule handles Defender platform updates.

| Autoruns field | Example value |
| --- | --- |
| `Category` | `Services` |
| `ImagePath` | `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe` |
| `LaunchString` | `"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe"` |
| `Signer` | `(Verified) Microsoft Windows Publisher` |

In both the image path and the launch string, the rule uses a regex for the version directory instead of requiring the literal `4.18.24090.11-0`. This lets the same rule filter expected service entries across Defender platform updates. The launch string still has to end at `MsMpEng.exe` or its closing quote, so an added argument breaks the match. [Defender platform rule](https://github.com/ig-labs/velociraptor-skills/blob/fc55ba621bc63f3f7c8970fa2d027254a9eb29f5/src/vraptor/resources/golden/autoruns-golden.csv#L87)

To add a rule, an analyst tests it against saved Autoruns results, reviews the entries it would exclude and approves it for the next database build. AI review can suggest candidates. [GoldenDB maintenance workflow](https://github.com/ig-labs/velociraptor-skills/blob/main/src/vraptor/resources/golden/README.md)

## Chunking and AI review

After filtering, vraptor sends the remaining entries to the model for analysis. Each request contains the review instructions, the expected reply format and a CSV chunk with one row per distinct Autoruns entry.

{{< figure src="/posts/2026/ai_ate_my_autoruns/autoruns-chunk-prompt.png" link="/posts/2026/ai_ate_my_autoruns/autoruns-chunk-prompt.png" alt="Review prompt from a saved run with four example Autoruns rows." width="760" >}}

Vraptor packs complete rows into each chunk up to the input token budget. Longer LaunchStrings leave room for fewer rows. Each chunk can be reviewed independently.

## What comes back from the model?

The model returns one tab-separated line per finding. In the reply below, `SUSPICIOUS 4 medium` flags row 4 in the review CSV, the PowerShell scheduled task. Vraptor validates the fields, checks that the row ID belongs to the chunk and requires a final `END` line. It then uses the row ID to look up the original command and an example host.

{{< figure src="/posts/2026/ai_ate_my_autoruns/autoruns-chunk-reply.png" link="/posts/2026/ai_ate_my_autoruns/autoruns-chunk-reply.png" alt="Sample reply showing SUSPICIOUS for DeviceSyncHelper on row 2, POTENTIAL_GOLDEN for Defender on row 3, SUSPICIOUS for the PowerShell task on row 4, and END on the final line." width="760" >}}

In this example, the model flagged the malicious DeviceSyncHelper task as `SUSPICIOUS` and identified the Defender service as a GoldenDB candidate.

{{< figure src="/posts/2026/ai_ate_my_autoruns/autoruns-hunt-results.png" link="/posts/2026/ai_ate_my_autoruns/autoruns-hunt-results.png" alt="Autoruns hunt results showing 18 medium-severity suspicious entries and 12 GoldenDB candidates." width="760" >}}

## Investigate the remaining leads

The report lists suspicious entries by severity and includes a reason and example hosts for each finding. Vraptor writes GoldenDB candidates to `autoruns_potential_golden.csv` for analyst review. An analyst can test a candidate such as the Defender DLP service against saved results before approving a rule for future hunts.

Row 4 gives us a script path and an example host. Autoruns shows how the task is configured to launch `monitor.ps1`. What does the script actually do?

{{< figure src="/posts/2026/ai_ate_my_autoruns/autoruns-powershell-triage.png" link="/posts/2026/ai_ate_my_autoruns/autoruns-powershell-triage.png" alt=`Medium-severity scheduled task running PowerShell with execution policy bypass to launch C:\Sources\monitor.ps1 on ctx-ddc01.example.test.` width="760" >}}

During hunt triage, scripts like **`monitor.ps1`** are easy to overlook, especially when several scripts need review. Collecting and reading each script takes time, so this work often gets a lower priority. With AI, we can ask Velociraptor to triage all greyware scripts in the hunt results. The Velociraptor skills collect the scripts through file upload, and the agent reviews each one and flags malware or anything that needs follow-up.

{{< figure src="/posts/2026/ai_ate_my_autoruns/monitor-script-review.png" link="/posts/2026/ai_ate_my_autoruns/monitor-script-review.png" alt="Review of Monitor.ps1 on ctx-ddc01 identifying Citrix monitoring and a signed webhook URL stored in plaintext." width="760" >}}

## Final thoughts

In this post, we covered several ways to optimise AI analysis. Reusing hunt results avoids collecting the same data twice. We reduce input tokens by selecting fields with security value and sending one CSV row per distinct entry. Returning findings by row ID keeps replies short and lets vraptor link each finding back to the evidence.

For detection, apply reviewed exclusions as early as possible. I have published **`Windows.Sysinternals.Autoruns.Filtered`** on the [**Velociraptor Artifact Exchange**](https://docs.velociraptor.app/exchange/artifacts/pages/autoruns.filtered/). It applies GoldenDB on the endpoint before upload. Fleet-wide prevalence filtering runs on the server because it needs results from multiple hosts. Enable **`CollectAll`** to bypass filtering and return every row from the selected Autoruns categories.
