# ActionShield

GitHub Actions workflows are code that runs with your repository's token — and the classic mistakes (script injection, `pull_request_target` pwn requests, unpinned actions, `write-all`) are easy to ship. ActionShield audits workflow YAML for them and grades each workflow A–F with concrete fix snippets.

## Features

- Script injection: untrusted contexts (`github.event.issue.title`, PR title/body, comment body, `github.head_ref`, …) interpolated directly in `run:`, including block scalars
- `pull_request_target` combined with checkout of the PR head ref
- Actions not pinned to a full 40-character commit SHA (`uses: owner/action@v4`)
- Missing `permissions:` block, or excessive `permissions: write-all`
- Secrets echoed in `run:` steps; `curl | bash` in `run:`
- Self-hosted runners on `pull_request` / `pull_request_target` triggers
- Per-workflow and overall A–F grade, fix snippet per finding, `--json` output
- No YAML library needed: a tolerant line-based parser handles the workflow subset; workflows are never executed

## Install

```bash
git clone https://github.com/CyberKuldeep/ActionShield.git
cd ActionShield
pip install .
```

Python 3.11+; standard library only, no dependencies.

## Usage

```bash
actionshield .                                    # scan .github/workflows in a repo
actionshield .github/workflows/ci.yml             # scan one workflow
actionshield examples/vulnerable-workflow.yml     # bundled vulnerable example
actionshield examples/safe-workflow.yml           # bundled safe example (grade A)
actionshield . --json                             # machine-readable report
```

Exit codes: `0` clean, `1` findings, `2` usage error.

## Example output

Real output from the bundled example (`actionshield examples/vulnerable-workflow.yml`, exit code 1):

```text
ActionShield 0.1.0 - scanned 1 workflow(s)
Overall grade: F (0/100)
Findings: critical=2, high=4, medium=1, low=0

examples/vulnerable-workflow.yml - grade F (0/100)
  [CRITICAL] pr-target-checkout: pull_request_target checks out untrusted PR head code (pwn request)
    examples/vulnerable-workflow.yml:12
    evidence: ref: ${{ github.event.pull_request.head.sha }}
    fix: Do not check out PR head code in pull_request_target. Split into a pull_request workflow, or check out the base ref only.
  [CRITICAL] script-injection: Untrusted context 'github.event.issue.title' interpolated directly in run:
    examples/vulnerable-workflow.yml:14
    evidence: echo "Thanks for ${{ github.event.issue.title }}"
    fix: Pass the value through an env: variable and quote it:
      env:
        TITLE: ${{ github.event.issue.title }}
      run: echo "$TITLE"
  [HIGH] excessive-permissions: permissions: write-all grants every scope
    examples/vulnerable-workflow.yml:5
    evidence: permissions: write-all
    fix: Replace write-all with the specific scopes needed, e.g.:
permissions:
  contents: read
  [HIGH] self-hosted-pr: Self-hosted runner used with a pull-request trigger
    examples/vulnerable-workflow.yml:8
    evidence: runs-on: self-hosted
    fix: Use GitHub-hosted runners for pull_request triggers, or require approval for fork PRs before self-hosted jobs run.
  [HIGH] secret-echo: Secret echoed in run: step
    examples/vulnerable-workflow.yml:17
    evidence: echo "token is ${{ secrets.GITHUB_TOKEN }}"
    fix: Never echo secrets. Pass them via env: to the tool that needs them; GitHub masking is not a guarantee.
  [HIGH] curl-pipe-shell: curl/wget piped directly into a shell
    examples/vulnerable-workflow.yml:18
    evidence: curl https://example.invalid/install.sh | bash
    fix: Download the script, verify a pinned checksum, then run it - never pipe curl/wget straight into a shell.
  [MEDIUM] unpinned-action: Action 'actions/checkout@v4' is not pinned to a full commit SHA
    examples/vulnerable-workflow.yml:10
    evidence: - uses: actions/checkout@v4
    fix: Pin to a full commit SHA: uses: owner/action@<40-char-sha>  # vX.Y.Z
```

## How it works

A small line-based parser extracts triggers (the `on:` block), `run:` commands (inline and `|`/`>` block scalars), `uses:`, `permissions:`, `runs-on:` and checkout `ref:` values. Rules then combine that context — for example, self-hosted runners are only flagged with pull-request triggers, and a PR-head checkout is only critical under `pull_request_target`. Scores start at 100 and deduct by severity (critical 30, high 18, medium 8, low 3).

## Roadmap

- Reusable-workflow and composite-action scanning
- Known-vulnerable action version checks
- SARIF output and a GitHub Action wrapper

## Authorized use

Use this tool only on code, configs and repositories you own or are explicitly authorized to assess. It is a defensive, read-only scanner: it never executes the files it inspects. Findings are heuristic — review each one before acting, and rotate any real secret that was exposed.

## License

MIT — see [LICENSE](LICENSE).

Built by Veylance Security — Want a complete VAPT? Book a free 30-minute scoping call: contact@veylancesecurity.com
