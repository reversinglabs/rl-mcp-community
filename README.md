# Spectra Assure Community MCP Server

The ReversingLabs Spectra Assure Community MCP Server checks open source packages for malware, vulnerabilities, tampering, and policy violations using [Spectra Assure Community](https://secure.software) data.

It runs as a Docker container and integrates with any MCP client (Gemini CLI, Claude Desktop, Claude Code, Cursor, and more) to enable on-demand security analysis directly within your development environment.

## Table of Contents

- [Spectra Assure Community MCP Server](#spectra-assure-community-mcp-server)
  - [Table of Contents](#table-of-contents)
  - [Overview](#overview)
    - [Tools](#tools)
      - [`rl_protect_scan`](#rl_protect_scan)
      - [`rl_protect_scan_manifest`](#rl_protect_scan_manifest)
      - [`rl_protect_summarize`](#rl_protect_summarize)
      - [`rl_protect_interpret`](#rl_protect_interpret)
      - [`rl_protect_diff_behavior`](#rl_protect_diff_behavior)
      - [`rl_protect_report`](#rl_protect_report)
    - [Artifact selection](#artifact-selection)
    - [Examples](#examples)
      - [Example 1: Checking a specific package version](#example-1-checking-a-specific-package-version)
      - [Example 2: Scanning a manifest file](#example-2-scanning-a-manifest-file)
      - [Example 3: Comparing package versions](#example-3-comparing-package-versions)
    - [Adjusting tool usage with custom prompts](#adjusting-tool-usage-with-custom-prompts)
  - [Installation and usage](#installation-and-usage)
    - [Getting the Docker image](#getting-the-docker-image)
    - [Mounting your project directory](#mounting-your-project-directory)
    - [Example setup with Gemini CLI](#example-setup-with-gemini-cli)
    - [Example setup with Claude Code](#example-setup-with-claude-code)
    - [Example setup with Claude Desktop](#example-setup-with-claude-desktop)
    - [Example setup with Ollama + Continue (Visual Studio Code)](#example-setup-with-ollama--continue-visual-studio-code)
  - [Configuration reference](#configuration-reference)
    - [Authentication](#authentication)
    - [Scan options](#scan-options)
    - [Network](#network)

## Overview

### Tools

#### `rl_protect_scan`

Scan open source packages for supply chain risk. Call this tool before adding, recommending, or importing any open source package. A `REJECT` result means the package has violated configured policy and should not be used.

**Arguments:**

*   `purls` (str, required): A comma-separated list of package PURLs. Version is optional; omitting it scans the latest version.

    *Examples:*
    ```
    pkg:npm/react@19.1.5,pkg:pypi/requests@2.32.3
    ```
    ```
    pkg:npm/express
    ```

*   `report_name` (str, required): A descriptive name for the report (e.g. `"express-scan"`, `"deps-update"`). A random suffix is appended automatically to avoid collisions.
*   `profile` (str, optional): Scanning profile keyword (`minimal`, `baseline`, `hardened`) or path to a custom profile. Default: `hardened`.
*   `check_deps` (str, optional): Comma-separated dependency scopes to scan. Must include `release`. Values: `release`, `transitive`. Default: `release` only. Looked-up dependencies of a PURL carry no development or optional label, so `develop` and `optional` are ignored with a warning.

The arguments below select a specific artifact for a target platform, so the scan assesses the file that would actually be installed rather than the package as a whole. They apply to PyPI packages only. See [Artifact selection](#artifact-selection).

*   `target_python` (str, optional): Target Python version, e.g. `"3.12"` or `"312"`. Required to enable artifact selection — the other `target_*` arguments do nothing without it.
*   `target_platform` (str, optional): Comma-separated platform tags or presets.
*   `target_os` (str, optional): `linux`, `macos`, or `windows`. Must be given with `target_arch`.
*   `target_arch` (str, optional): `x86_64`, `x86`, or `arm64`. Must be given with `target_os`.
*   `target_libc` (str, optional): `glibc`, `musl`, or `none`. Requires `target_os` and `target_arch`.
*   `target_implementation` (str, optional): `cp` (default), `pp`, `jy`, `ip`, or `py`.
*   `target_abi` (str, optional): Comma-separated ABI tags, e.g. `"cp312,abi3"`.

**Returns:**

A compact JSON summary. Use `rl_protect_summarize` for full assessment detail on any package.

```json
{
  "report_id": "express-scan-a1b2c3d4",
  "metadata": { "timestamp": "...", "duration": "...", "profile": "..." },
  "summary": { "reject": 0, "warn": 1, "pass": 0, "total": 1 },
  "packages": [
    {
      "purl": "pkg:npm/express@5.1.0",
      "recommendation": "APPROVE",
      "worst_status": "warning",
      "worst_label": "1 high severity vulnerabilities"
    }
  ],
  "errors": []
}
```

#### `rl_protect_scan_manifest`

Scan a manifest or lock file for supply chain risk. The file must be accessible inside the container via a volume mount. Supported files are listed at [package-manifest-coverage](https://docs.secure.software/concepts/package-manifest-coverage):

| Ecosystem | Files |
| --        | --    |
| Node.js   | `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` (Classic) |
| Python    | `requirements.txt`, `pyproject.toml`, `setup.cfg`, `poetry.lock`, `uv.lock` |
| Ruby      | `Gemfile`, `gemspec`, `Gemfile.lock` |
| .NET      | `packages.config` |
| Java      | `pom.xml` |

Any `.txt` file whose name contains `requirements` (`requirements-dev.txt`, `test-requirements.txt`, ...) is read as `requirements.txt`.

**Arguments:**

*   `manifest_path` (str, required): Container-relative path to the manifest file (e.g. `"/project/package.json"`).
*   `report_name` (str, required): A descriptive name for the report.
*   `profile` (str, optional): Scanning profile keyword or path. If not specified, the predefined `hardened` profile is used by default.
*   `check_deps` (str, optional): Comma-separated dependency scopes to scan. Must include `release` or `develop`. Values: `release`, `develop`, `optional`, `transitive`. Default: `release` only.
*   `manifest_format` (str, optional): The manifest type to read the file as, for a file whose name is not one of the supported names, e.g. `"requirements.txt"` for `/project/deps.txt`. Takes any file name from the table above.
*   `target_python`, `target_platform`, `target_os`, `target_arch`, `target_libc`, `target_implementation`, `target_abi` (str, optional): Artifact selection, as described for [`rl_protect_scan`](#rl_protect_scan). PyPI packages only, so they have no effect on a `package.json`, `Gemfile`, `packages.config` or `pom.xml` scan.

**Returns:**

The same compact JSON structure as `rl_protect_scan`. Use `rl_protect_summarize` for full assessment details on any package.

#### `rl_protect_summarize`

Summarize packages with issues from a saved report. Returns full assessment details (secrets, licenses, vulnerabilities, hardening, tampering, malware, repository) for packages with a `REJECT` recommendation or any non-pass result. Passing packages are omitted. Aggregate counts cover the full scan.

**Arguments:**

*   `report_id` (str, required): The `report_id` returned by `rl_protect_scan`.

#### `rl_protect_interpret`

Extract a specific slice of a saved report as structured JSON.

**Arguments:**

*   `report_id` (str, required): The `report_id` returned by `rl_protect_scan`.
*   `task` (str, required): One of: `vulnerabilities`, `indicators`, `malware`, `overrides`, `governance`, `dependencies`, `errors`.
*   `package` (str, optional): PURL substring to filter results to a specific package.

#### `rl_protect_diff_behavior`

Compare behaviors between two versions of the same package. Detects suspicious changes that may indicate supply chain tampering — assessment regressions, new malware indicators, added CVEs, and policy violations.

**Arguments:**

*   `package` (str, required): Package name to compare (substring match).
*   `report_id` (str): Report containing both versions (from a single scan).
*   `old_report_id` / `new_report_id` (str): Separate reports for old and new versions.
*   `old_version` / `new_version` (str, optional): Pin specific versions when more than two are present.
*   `reverse` (bool, optional): Swap old and new (use when downgrading).

#### `rl_protect_report`

Generate a structured Markdown report from a saved scan report. The report includes a summary table, per-package assessment details, malware and governance callouts, a vulnerability table, and a prioritised version update plan.

**Arguments:**

*   `report_id` (str, required): The `report_id` returned by `rl_protect_scan`.
*   `template` (str, optional): Report template controlling the level of detail. Default: `expanded`.

    | Template | Content |
    |----------|---------|
    | `concise` | Summary table (linked to Spectra Assure Community) + Version Update Plan only |
    | `expanded` | Rejected and warning packages with assessment, vulnerabilities, and license info |
    | `verbose` | Full detail: rejected + warnings + passing, assessment table, policy violations |

*   `output_path` (str, optional): Container path inside `/output` where the Markdown file will be written (e.g. `"/output/report.md"`). Requires the `/output` volume mount. When omitted, the Markdown is returned as a string.

**Returns:**

The file path (when `output_path` is provided) or a Markdown string (when omitted).

### Artifact selection

A PyPI package usually ships several artifacts for the same version — one wheel per Python version and platform, plus a source distribution. By default a scan assesses the package as a whole. The `target_*` arguments on `rl_protect_scan` and `rl_protect_scan_manifest` narrow it to the single artifact that would actually be installed on a given platform.

`target_python` switches the feature on. Nothing else takes effect without it.

There are two ways to name the platform, and you should use one or the other rather than both. Supplying both selects the union of the two, which is wider than intended.

The first is `target_platform`, which takes a preset or an explicit platform tag:

| Preset | Aliases | Platform tag |
| --     | --      | --           |
| `linux-x86_64`       | `linux-x64`, `linux-amd64` | `manylinux_2_28_x86_64` |
| `linux-aarch64`      | `linux-arm64`              | `manylinux_2_28_aarch64` |
| `linux-musl-x86_64`  | `linux-musl-x64`           | `musllinux_1_2_x86_64` |
| `linux-musl-aarch64` | `linux-musl-arm64`         | `musllinux_1_2_aarch64` |
| `macos-arm64`        | `macos-aarch64`            | `macosx_11_0_arm64` |
| `macos-x86_64`       | `macos-x64`, `macos-intel` | `macosx_11_0_x86_64` |
| `windows-x64`        | `windows-amd64`, `win64`   | `win_amd64` |
| `windows-x86`        |                            | `win32` |
| `windows-arm64`      |                            | `win_arm64` |

The second is to compose it from `target_os` and `target_arch`, which must be given together, plus `target_libc` on Linux. `target_os` and `target_libc` accept an optional `:version` suffix that acts as a floor, so `glibc:2.34` accepts manylinux builds for 2.34 or newer and `macos:12.0` accepts a macOS deployment target of 12.0 or newer.

`target_platform` and `target_abi` accept several values as a comma-separated list.

When artifact selection is in effect, each entry in `packages[]` gains an `artifact` field naming the selected file. The `purl` field stays clean:

```json
{
  "purl": "pkg:pypi/charset-normalizer@3.4.9",
  "artifact": "charset_normalizer-3.4.9-cp312-cp312-manylinux_2_28_x86_64.whl",
  "recommendation": "APPROVE",
  "worst_status": "pass",
  "worst_label": ""
}
```

If no artifact matches the target, rl-protect falls back to the version's source distribution when one exists. Otherwise no artifact is pinned.

### Examples

#### Example 1: Checking a specific package version

> **Prompt:**
> ```
> Check if @crowdstrike/commitlint version 8.1.2 is okay to use
> ```
>
> The LLM calls `rl_protect_scan` with `purls="pkg:npm/@crowdstrike/commitlint@8.1.2"` and presents the results using the display format embedded in the tool description.

#### Example 2: Scanning a manifest file

> **Prompt:**
> ```
> Scan my project dependencies for security issues
> ```
>
> The container must have the project directory mounted (`-v /path/to/project:/project:ro`). The LLM calls `rl_protect_scan_manifest` with the path to the manifest file (e.g. `"/project/package.json"`). It can then use `rl_protect_interpret` to drill into specific findings.

#### Example 3: Comparing package versions

> **Prompt:**
> ```
> I'm upgrading express from 4.21.0 to 5.1.0 — are there any new risks?
> ```
>
> The LLM scans both versions together with `rl_protect_scan`, then calls `rl_protect_diff_behavior` with the `report_id` to compare assessment changes, new CVEs, and behavior indicator diffs between versions.

### Adjusting tool usage with custom prompts

The tool descriptions influence how the LLM uses them. `rl_protect_scan` includes the hint *"Call this tool before adding, recommending, or importing any open source package"*, which nudges proactive scanning. You can reinforce or adjust this behavior through your MCP client's system prompt or custom instructions.

## Installation and usage

**Prerequisites:**
- [Docker](https://www.docker.com/products/docker-desktop/)
- A ReversingLabs Spectra Assure account ([Community](https://secure.software) or Enterprise)

### Getting the Docker image

The image is on Docker Hub. Docker pulls it automatically on first run, so just configure your MCP client as shown below.

To build it yourself (e.g. to add a corporate CA certificate):

```sh
git clone https://github.com/reversinglabs/rl-mcp
docker build -t reversinglabs/rl-mcp-community:latest rl-mcp
```

### Mounting your project directory

The container cannot access your host filesystem by default. Two optional volume mounts extend its capabilities:

| Mount | Purpose | Access |
|-------|---------|--------|
| `-v /path/to/your/project:/project:ro` | Manifest scanning with `rl_protect_scan_manifest` — pass container-relative paths like `"/project/package.json"` | Read-only |
| `-v /path/to/your/reports:/output` | Report file output with `rl_protect_report` — pass `output_path="/output/report.md"` to write there | Read-write |

Keeping the project mount read-only ensures the container can never write back into your source tree. The `/output` mount is separate so write access is scoped only to the reports directory.

Add the relevant `-v` flags to the `args` array in your MCP client configuration. See the per-client examples below.

### Example setup with Gemini CLI

**Prerequisites:**
- [Gemini CLI](https://github.com/google-gemini/gemini-cli)

Add the following to your Gemini `settings.json` file:
* Windows: `%USERPROFILE%\.gemini\settings.json`
* macOS & Linux: `~/.gemini/settings.json`

NOTE: A local `.gemini/settings.json` in your project's directory can override the global settings.

**Community account:**
```jsonc
{
  // ... other settings
  "mcpServers": {
    "rl_mcp_server": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i",
        "-e", "RL_TOKEN=rlcmm-your-token-here",
        "-v", "/path/to/your/project:/project:ro",  // optional: for manifest scanning
        "-v", "/path/to/your/reports:/output",       // optional: for report file output
        "reversinglabs/rl-mcp-community:latest"
      ]
    }
  }
}
```

**Enterprise account:**
```jsonc
{
  // ... other settings
  "mcpServers": {
    "rl_mcp_server": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i",
        "-e", "RL_TOKEN=rls3c-your-token-here",
        "-e", "RL_PORTAL_SERVER=https://my.secure.software/organization",
        "-e", "RL_PORTAL_ORG=MyOrganization",
        "-v", "/path/to/your/project:/project:ro",  // optional: for manifest scanning
        "-v", "/path/to/your/reports:/output",       // optional: for report file output
        "reversinglabs/rl-mcp-community:latest"
      ]
    }
  }
}
```

### Example setup with Claude Code

```bash
claude mcp add --transport stdio rl-protect \
  -- docker run --rm -i \
  -e RL_TOKEN=rlcmm-your-token-here \
  -v /path/to/your/project:/project:ro \
  -v /path/to/your/reports:/output \
  reversinglabs/rl-mcp-community:latest
```

Note: the token must be passed via `-e` in the Docker args, not via `--env`, since `--env` sets variables on the host process and they don't propagate into the container. Both `-v` mounts are optional — see [Mounting your project directory](#mounting-your-project-directory).

### Example setup with Claude Desktop

Add to your Claude Desktop configuration file:
* Windows: `%APPDATA%\Claude\claude_desktop_config.json`
* macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`

```json
{
  "mcpServers": {
    "rl-protect": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i",
        "-e", "RL_TOKEN=rlcmm-your-token-here",
        "-v", "/path/to/your/project:/project:ro",
        "-v", "/path/to/your/reports:/output",
        "reversinglabs/rl-mcp-community:latest"
      ]
    }
  }
}
```

Both `-v` mounts are optional — see [Mounting your project directory](#mounting-your-project-directory).

### Example setup with Ollama + Continue (Visual Studio Code)

**Prerequisites:**
- [Ollama](https://ollama.com)
- A local model from the [Ollama Library](https://ollama.com/library) (e.g., `llama3.1:8b`)
- [Visual Studio Code](https://code.visualstudio.com/)
- The [Continue VS Code extension](https://marketplace.visualstudio.com/items?itemName=Continue.continue)

1. **Add the MCP Server in Continue:**
   - Open the Continue extension (left sidebar) and go to `Settings -> Tools -> Add MCP Server`.
   - This will create a `new-mcp-server.yaml` file in your workspace.

2. **Configure the MCP Server:**
   ```yaml
   name: Spectra Assure Community MCP
   version: 0.0.1
   schema: v1
   mcpServers:
     - name: Spectra Assure Community MCP
       command: docker
       args:
         - run
         - --rm
         - -i
         - -e
         - RL_TOKEN=rlcmm-your-token-here
         - -v
         - /path/to/your/project:/project:ro  # optional: for manifest scanning
         - -v
         - /path/to/your/reports:/output      # optional: for report file output
         - reversinglabs/rl-mcp-community:latest
       env: {}
   ```

3. **Verify the setup:**
   - The server should appear under `Continue Settings -> Tools -> MCP Servers` and be running.

4. **Configure the Continue Agent:**
   - In Continue, use the `Plan` or `Agent` mode to interact with MCP Servers (`Chat` mode is not supported).
   - Select the `Agent` mode.
   - Add the local LLM you have installed (e.g., `Llama 3.1 8B`).

## Configuration reference

All configuration is via environment variables passed to the container.

### Authentication

| Variable | Required | Description |
|----------|----------|-------------|
| `RL_TOKEN` | Yes | Spectra Assure Community token. Prefix determines account type: `rlcmm` = Community, `rls3c` = Enterprise. |
| `RL_PORTAL_SERVER` | Enterprise only | Portal server URL (e.g. `https://my.secure.software/organization`) |
| `RL_PORTAL_ORG` | Enterprise only | Portal organization name |
| `RL_PORTAL_GROUP` | No | Portal group (Enterprise only) |

### Scan options

| Variable | Default | Description |
|----------|---------|-------------|
| `RL_PROFILE` | rl-protect default | Scan profile: `minimum`, `baseline`, `hardened`, or path to custom profile |
| `RL_CONCURRENCY` | — | Number of threads for dependency lookups |
| `RL_SCAN_TIMEOUT` | `600` | Scan timeout in seconds |
| `RL_PROTECT_BIN` | `rl-protect` | Path to the `rl-protect` binary |
| `RL_REPORTS_DIR` | `/app/reports` | Directory where scan reports are stored inside the container |
| `RL_SCRIPTS_DIR` | `/app/scripts` | Directory where interpretation scripts are located inside the container |
| `RL_OUTPUT_DIR` | `/output` | Directory where `rl_protect_report` writes Markdown files; mount a host directory here for access |

### Network

| Variable | Description |
|----------|-------------|
| `RL_CA_PATH` | Path to custom CA certificate store |
| `RL_PROXY_SERVER` | Proxy URL |
| `RL_PROXY_PORT` | Proxy port |
| `RL_PROXY_USER` | Proxy username |
| `RL_PROXY_PASSWORD` | Proxy password |

<!-- rebuild docker: 2026-04-09; rl-protect 1.0.1.0 -->
<!-- rebuild docker: 2026-04-09; rl-protect 1.0.2.0 -->
<!-- rebuild docker: 2026-05-21; rl-protect 1.0.3.0 -->
<!-- rebuild docker: 2026-10-08; rl-protect 1.1.1.0 -->
<!-- rebuild docker: 2026-10-22; rl-protect 1.2.0.0 -->
<!-- rebuild docker: 2026-12-17; rl-protect 1.3.2.0 -->
