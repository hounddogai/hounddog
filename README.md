# HoundDog.ai

**Deterministic Privacy Code Scanner for GDPR Data Mapping Evidence and Proactive AI Governance**

HoundDog.ai builds lightweight, Rust-based code scanners that give you a living, code-derived view of the services,
APIs, dataflows, and external integrations across the software you build. Deterministic analysis, refreshed on every
commit, across every repo.

> Need org-wide gRPC service mapping for your AI coding agents, covering every service, API, and field across monorepos
> and microservices? See [ProtoMap](https://github.com/hounddogai/protomap).

## Privacy Code Scanner

The [Privacy Code Scanner](https://hounddog.ai/privacy-code-scanning/) provides deterministic, code-level evidence of
sensitive dataflows across logs, storage, APIs, third parties, and AI integrations.

Surveys go stale. Privacy platforms infer dataflows after deployment. AI-only approaches produce inconsistent evidence
and waste tokens on discovery. Our engine continuously maps what developers actually implement, including shadow AI and
SDKs, with accurate, reproducible results as code changes.

A fast, deterministic engine handles discovery, and AI is used selectively for reasoning and context. That means
predictable performance and minimal latency, so the scanner runs directly in CI on standard CPU infrastructure.

It powers Replit's Security Agent at massive scale (100k daily scans) and is used by Fortune 1000 companies across
technology, finance, and healthcare.

## Use Cases

- **[Prevent sensitive data leaks](https://hounddog.ai/data-minimization-and-pii-leak-prevention/).** Catch leaks into
  application logs and other risky mediums before they reach production.
- **[Enable proactive AI governance](https://hounddog.ai/ai-governance-and-shadow-ai-discovery/).** Discover AI
  integrations and see exactly what types of data are shared with them.
- **[Ground GDPR data mapping in code evidence](https://hounddog.ai/gdpr-data-mapping-ropa-privacy-assessments/).** Give
  privacy teams deterministic evidence of actual dataflows so they can prevent risks instead of documenting them after
  the fact.
- **[Keep RoPA updated at development speed](https://hounddog.ai/records-of-processing-activities-ropa/).** Reflect new
  categories of personal data and subprocessors as developers introduce them, instead of lagging one or two quarters
  behind the code.

## HoundDog.ai in Action

With the self-hosted or cloud platform, your organization's data map becomes queryable in plain English:

- An AppSec engineer asks where auth tokens are leaking in plaintext into application logs.
- A privacy engineer asks which third-party integrations receive PII.
- An AI governance team asks which AI integrations exist and what sensitive data reaches them.

![HoundDog.ai data map showing data elements, dataflows, and data sinks across scanned repositories](images/interactive-org-wide-data-map.png)

For example, *"Which third-party and AI integrations have confirmed sensitive data flows?"* queries the underlying
dataflow graph and returns the relevant integrations, sensitive data elements, repositories, code locations, and risk
status.

![HoundDog.ai AI Chat answering a plain-English question with a filtered view of risky third-party and AI dataflows](images/assistant-dataflow-query.png)

## Technical Highlights

- **Deterministic static analysis.** The same commit produces the same result, every time. No prompt sensitivity, and
  your AI tokens are saved for higher-value work like reasoning over detected dataflows.
- **Deep dataflow tracing.** Tracks sensitive data such as PII, PHI, CHD, and auth tokens through transformations across
  files, functions, and procedures, regardless of nesting depth. Dataflows are flagged when they reach a data sink,
  whether controlled (a database) or high-risk (an LLM prompt or application logs).
- **Broad coverage, fully customizable.**
  [100+ sensitive data types](https://github.com/hounddogai/hounddog/blob/main/data-elements.md) and
  [900+ data sinks](https://github.com/hounddogai/hounddog/blob/main/data-sinks.md) supported out of the box. You can
  also [create your own data element and data sink rules](https://docs.hounddog.ai/platform/scanner-rules/).
- **Built for large codebases.** Scans millions of lines of code in under a minute on a modern laptop.
- **AI integration (highly recommended).** AI reduces false positives, adds context, and lets you query the data map in
  plain English, using only each finding's dataflow trace and source file (see [FAQ](#does-your-scanner-use-ai)).

## Installation

### Self-Hosted Platform + CLI Scanner (recommended)

Follow the
[self-hosted platform installation instructions](https://github.com/hounddogai/hounddog/tree/main/self-hosted). The
platform runs in lightweight Docker containers (`hounddogai/hounddog-self-hosted`), on a developer's computer (ideal for
POCs) or on a server for your organization. Its installer also installs the CLI scanner.

[Enable the AI integration](https://docs.hounddog.ai/platform/ai-settings/) with your organization's API key for the
full experience: the scanner discovers, AI reasons over the detected dataflows, and you query the results in plain
English.

### CLI Scanner Only

For use with the cloud platform, or if you prefer results in the console or as Markdown reports.

**Linux and macOS**

```sh
curl -fsSL https://hounddog.ai/install.sh | sh
```

The script installs the CLI in `~/.hounddog`, links to it from `~/.local/bin`, and adds `~/.local/bin` to your `PATH` in
your shell's profile. Run as root, it installs the CLI in `/usr/local/bin` for all users instead. On macOS, the CLI
requires Apple silicon. On an Intel Mac, use the `hounddogai/hounddog` Docker image instead.

**Windows**

```powershell
irm https://hounddog.ai/install.ps1 | iex
```

The script installs the CLI in `%LOCALAPPDATA%\hounddog\bin` and adds that directory to your `PATH`. Run as an
administrator, it installs the CLI in `%ProgramFiles%\hounddog\bin` for all users instead.

**Manual Download**

Download the binary for your computer, `hounddog-<os>-<arch>` (with `.exe` on Windows), from the
[releases page](https://github.com/hounddogai/hounddog/releases), and check it against the release's `SHA256SUMS`. A
binary that you download yourself never updates itself.

### Updates

The CLI keeps itself up to date: at most once a day, a command downloads a newer release in the background, and the next
command runs it. Commands with `--local` never do, so if you always pass it, run `hounddog update` from time to time.
Automatic updates are off in CI and in containers. They are also off when the CLI is installed for all users: to upgrade
it, run the install script again as root or as an administrator. To control updates yourself:

- `hounddog update` updates the CLI now.
- `hounddog update --auto off` turns automatic updates off, and `--auto on` turns them on again.
- `hounddog update --rollback` goes back to the version that the last update replaced.
- `HOUNDDOG_DISABLE_AUTOUPDATE=1` turns automatic updates off wherever this environment variable is set.

To install one version and stay on it, name it in the install command. This also turns automatic updates off, and
installing without a version turns them on again:

```sh
curl -fsSL https://hounddog.ai/install.sh | sh -s -- --version 4.0.0
```

```powershell
& ([scriptblock]::Create((irm https://hounddog.ai/install.ps1))) -Version 4.0.0
```

### Uninstallation

These commands remove the CLI, its configuration, which can hold API keys, and its local scan state, which holds copies
of scanned source files. They leave a self-hosted platform and its data in `~/.hounddog/self-hosted` intact. To remove
those, see [the self-hosted instructions](https://github.com/hounddogai/hounddog/tree/main/self-hosted#uninstall).

**Linux and macOS**

```sh
rm -rf ~/.local/bin/hounddog ~/.hounddog/bin ~/.hounddog/versions ~/.hounddog/settings.json \
  ~/.hounddog/updates.json ~/.hounddog/updates.lock ~/.config/hounddog ~/.local/share/hounddog
rmdir ~/.hounddog 2> /dev/null || true
sudo rm -f /usr/local/bin/hounddog  # Only if installed as root
```

**Windows**

```powershell
Remove-Item -Recurse -Force "$env:LocalAppData\hounddog"  # CLI and local scan state
Remove-Item -Recurse -Force "$env:AppData\hounddog"       # Configuration, if it exists
Remove-Item -Recurse -Force "$env:ProgramFiles\hounddog"  # Only if installed as administrator
```

## Usage

```sh
hounddog scan [OPTIONS] [PATH]
```

- **Self-hosted platform:** results appear at http://localhost:3300 by default. A trial installation connects the CLI
  automatically. For a production installation, create an organization API key in Settings > API Keys, under
  Organization, and set `HOUNDDOG_API_KEY` to the key and `HOUNDDOG_URL` to the platform's URL, such as
  `https://hounddog.example.com`.
- **Cloud platform:** set `HOUNDDOG_API_KEY` to your API key and results are uploaded to the platform.
- **CLI only:** pass `--local` (or `--no-cloud`), and results are displayed in the console. `--no-cloud-upload` uses the
  platform's settings without uploading the results.

For a quick demo, scan our Python test repository:

```sh
git clone https://github.com/hounddogai/hounddog-test-python
hounddog scan hounddog-test-python
```

Generate a Markdown report with `--output-format=markdown`:

```sh
hounddog scan hounddog-test-python --output-format=markdown --output-path=report.md
```

We recommend the Markdown Viewer Chrome extension for viewing reports (see
[setup and sample report](https://github.com/hounddogai/hounddog/blob/main/sample-report.md)).

### More Options

```sh
hounddog scan --output-format=json                # Results as versioned JSON
hounddog scan --output-format=sarif               # Results as SARIF (requires an API key)
hounddog data-elements list --output-format=html  # Supported data elements (HTML)
hounddog data-sinks list --output-format=html     # Supported data sinks (HTML)
hounddog [COMMAND] --help                         # All commands and options
```

### Coding Agents

`hounddog mcp` lets coding agents scan the repository and read its scan results over MCP, on standard input and output.
Add it to Claude Code from the repository's directory:

```sh
claude mcp add hounddog -- hounddog mcp
```

### Docker

The `hounddogai/hounddog` image runs the scanner on Linux (amd64 and arm64) without installing it. Mount the root of a
Git checkout at `/data`, the image's working directory, and pass the API key from your environment:

```sh
docker run --rm -v "$PWD:/data" -e HOUNDDOG_API_KEY hounddogai/hounddog hounddog scan
```

- The image scans Git repositories only: Git metadata names the repository whose results the scan replaces.
- The image never updates itself. Either use the tag of a version, such as `hounddogai/hounddog:4.0.0`, and change it
  when you want a newer one, or use a tag that moves, such as `latest`, and run `docker pull` regularly.
- Docker passes on only the variables you name, so in CI, name your CI provider's too, such as
  `-e JENKINS_URL -e BRANCH_NAME -e CHANGE_TARGET -e CHANGE_BRANCH -e CHANGE_FORK` for Jenkins. Without them, the
  scanner cannot tell that it runs in CI, or a pull request build from a branch build.
- Without `HOUNDDOG_API_KEY`, the scan warns, uses the bundled rules only, and uploads nothing. In CI, it fails instead
  (see [CI Pipelines](#ci-pipelines)).
- Self-hosted platforms also need `-e HOUNDDOG_URL`. Write output files under `/data`, such as
  `--output-path=/data/report.md`, to keep them.

### CI Pipelines

`--fail-severity-threshold=<info|low|medium|high>` fails the build with exit code 3 on a risky dataflow at or above the
threshold, after every output and the upload. `--severity` only chooses what the outputs show; it never changes what
fails the build. Dataflows that are ignored or snoozed on the platform never fail it, and the severities that a user or
an AI review set on the platform apply.

- **Pull request builds** fail only on risky dataflows that are new to the pull request's target branch. The scanner
  reads the target branch from the CI provider's variables, such as Jenkins' `CHANGE_TARGET` (Jenkins is detected by
  `JENKINS_URL`, or named with `--ci=jenkins`), or from `HOUNDDOG_GIT_BASE_BRANCH`, which takes precedence. Without a
  target branch, every risky dataflow counts as new.
- **Branch builds**, such as those of `main`, have no target branch, so every risky dataflow at or above the threshold
  fails the build until it is fixed, or ignored on the platform.
- In CI, the scan fails when `HOUNDDOG_API_KEY` is not set. Otherwise, builds that lack the key by mistake would pass
  without uploading anything. Pass `--local` to scan with the bundled rules only.
- In CI, a scan that uploads needs Git metadata, which names the scanned repository: with `--no-git`, or outside a Git
  checkout, it fails unless `--no-cloud-upload` skips the upload.
- Pull requests from forks need `--no-cloud-upload` too, because their results would replace those of the repository's
  own branch of the same name.

### Error Reports

When the CLI itself fails, such as with a crash, it reports the error to the HoundDog.ai platform it uses with your API
key: the HoundDog.ai cloud, or your own server if you host the platform, which passes nothing on to HoundDog.ai. A
report holds the error message, which can name a file, the place in the CLI's own code, the command's name, the CLI's
version, and where it runs: the operating system, the processor architecture, the CI provider, and whether it is in
Docker. It never holds source code. Pass `--no-error-reports`, or set `HOUNDDOG_DISABLE_ERROR_REPORTS=1`, to send none.
Commands with `--local` or without an API key never send any.

### Excluded Files

The scanner skips the files that the repository's `.gitignore` files exclude. It also skips the files that match the
patterns of one more list, the first of these that applies:

1. The `.hounddogignore` file at the repository's root, if there is one, in `.gitignore` syntax.
2. The file patterns on the HoundDog.ai platform, if the scan uses an API key.
3. The scanner's default patterns. The platform's list starts as a copy of them.

A scan of a subdirectory covers the files that a scan of the repository's root covers in it, so a directory that these
rules exclude has no files to scan.

### Exit Codes

- `0`: the scan succeeded.
- `1`: the scan failed with an error.
- `2`: the command line is invalid.
- `3`: `--fail-severity-threshold` found a risky dataflow at or above the threshold, so a CI pipeline can block the
  change while still telling it apart from a scan error.

## Pricing

See the [HoundDog.ai Pricing Page](https://hounddog.ai/pricing/).

## FAQ

### How can I trust your scanner?

Visit our [Trust Center](https://security.hounddog.ai/) for our latest SOC 2 report, penetration testing results, and
SBOM details.

### Does your scanner send my code to external servers?

Not by default. Scans run locally on your machine or CI runner, and code leaves it only for destinations your
organization sets up:

- **HoundDog.ai platform:** when connected, the scanner uploads scan results, including the source files where dataflows
  were detected, so you can review each finding in context. The self-hosted platform runs entirely inside your network,
  so this code and the resulting data map stay within your infrastructure.
- **AI integration:** the platform reviews each uploaded finding using only its dataflow trace and the source file where
  it was detected, with the HoundDog.ai cloud platform's built-in AI or the AI provider your organization configures.

### Does your scanner use AI?

Scans run on a deterministic static analysis engine, which keeps them fast, cheap, and free of hallucinations.

**AI integration (cloud and self-hosted).** On the HoundDog.ai cloud platform, AI works out of the box with Google
Gemini on Vertex AI. Your organization can also choose its own provider (AWS Bedrock, Anthropic, OpenAI, Google Gemini,
Google Agent Platform, Microsoft Foundry, or xAI) and API key, on the cloud or self-hosted platform. Findings, traces,
and source context then go directly to that provider under the DPA and terms your organization holds with it. The AI
layer runs on the platform: it auto-closes false positives, adjusts severities, and adds context to findings the scanner
already produced.

**Rule development.** HoundDog.ai uses AI internally to help generate and update detection rules before they ship with
the scanner. Customer code and scan results are never used for this, and HoundDog.ai does not use customer code,
findings, prompts, or responses to train AI models.

### Why not just use an LLM?

We recommend using both. HoundDog.ai is built to make your AI more effective, not to replace it.

- **Spend tokens on reasoning, not discovery.** The scanner finds and traces sensitive dataflows, so your AI tokens go
  to higher-value work like assessing risk, reviewing dataflows, and answering questions about your data map.
- **Evidence you can stand behind.** The same commit always produces the same result. That reproducibility makes
  findings usable as evidence for GDPR data mapping, RoPA, and audits, where AI-generated output that varies with the
  prompt may not yet be accepted.
- **Easy to roll out org-wide.** The Rust scanner runs in CI on standard CPU infrastructure, across every repo and every
  commit, with negligible impact on build times.

### How is this different from secrets scanners like GitLeaks or TruffleHog?

Secrets scanners find credentials hardcoded in code, such as API keys, passwords, or tokens:

```python
exposed_api_key = "sk-proj-1234567890-abcdefghijklmnopqrstuvwxyz"
```

HoundDog.ai tracks how sensitive data actually *flows* through code, across assignments and transformations:

```python
import logging
import os

logger = logging.getLogger(__name__)

# HoundDog.ai detects that `foo` is an authentication token.
foo = os.environ.get("MY_API_KEY")

# HoundDog.ai traces values through various code paths.
bar = {"message": f"api_key={foo}".strip()}

# HoundDog.ai detects that `bar` contains an authentication token (tainted) and is leaked to a log.
logger.info("data=%s", bar)
```

### How is this different from Semgrep or CodeQL?

Semgrep and CodeQL are powerful and highly customizable, but their rules take significant upfront investment to learn
and maintain.

HoundDog.ai works out of the box: broad, high-quality coverage of data elements and data sinks from day one, with
[custom rules](https://docs.hounddog.ai/platform/scanner-rules/) when you need them. It is purpose-built for dataflow
analysis, scales efficiently to large codebases, and detects complex dataflows that general-purpose tools miss.

### Your scanner missed a dataflow!

Our rules are constantly evolving. Please report any false positives or negatives and we will address them.

## Documentation

See the [HoundDog.ai documentation](https://docs.hounddog.ai/).

## License

See [license information](https://hounddog.ai/terms-of-service/) for HoundDog.ai's software.

## Contact

Questions or feedback? Open a GitHub issue or email support@hounddog.ai.
