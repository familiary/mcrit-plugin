# Changelog

All notable changes to both plugins are documented in this file, in the format of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). [RELEASING.md](RELEASING.md) states what
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) covers for each plugin, and how and when
to add an entry. Release headings carry the IDA plugin's version; an entry that names IDA, Binary
Ninja or Ghidra applies to that plugin only.

## [Unreleased]

### Added

- Ghidra: a new MCRIT plugin for Ghidra 12.0 or newer in PyGhidra mode, with the toolbar and tabs of
  the IDA and Binary Ninja plugins in a window docked into the CodeBrowser, one session per open
  program. Reports are exported from Ghidra's own analysis through SMDA (4.9.0 or newer), matched
  local blocks are tinted in the listing with markers that are not saved with the program, remote
  CFGs open in Ghidra's graph view, and the settings are under Tool Options > MCRIT. It installs as a
  Ghidra extension ZIP, built by `scripts/ghidra/package_extension.py`, or runs from a clone; see
  the README for setup. Its toolbar and tabs use
  the same icons, at 24 px in the toolbar and in the theme's text colour from when the window
  opens. Converting, uploading and exporting wait for auto-analysis to finish, a wait the task's
  Cancel button ends, and Clear Match Coloring in the MCRIT window's menu removes the tint. Not
  released yet; versioned on its own from 0.1.0.
- IDA and Binary Ninja: a Settings button on the toolbar, a "Change..." link on the remote server
  line, and a Settings entry in the menus (IDA: Edit → Plugins → MCRIT4IDA Settings...; Binary
  Ninja: Plugins → MCRIT → Settings). In IDA they open the Plugin Settings Manager on mcrit-ida when
  `ida-settings-editor` is installed; in Binary Ninja, Settings on the MCRIT group. Without the
  settings editor, IDA shows the plugin's own form for the server, API token, username and timeout;
  it saves only the fields you changed, greys out the ones `config_override.json` forces, and
  connects again at once. Closing the settings window or tab opened this way also picks up a
  changed token, username or timeout without reopening the plugin. A changed server is picked up
  the same way until the plugin holds results from the current one; after that, it says so, keeps
  the current server with its token and username, and reopening the plugin switches. An answer
  that arrives from the previous server after a switch is dropped, and a converted sample is
  looked up on the new server. Server URLs that differ only by a trailing slash are the same
  server. A server forced by `config_override.json` is not checked when the other fields are
  saved, and if saving fails partway, the settings saved before the failure are used; a new server
  among them that waits for a reopen is named in the warning.
- A failed connection check while the server is still the default `http://127.0.0.1:8000/` points
  at the Settings button (Ghidra: Edit > Tool Options > MCRIT).
- IDA: opening a matched function's graph, or a block match's function, tints the matched basic
  blocks of the local function in IDA's disassembly and graph views, as Binary Ninja and Ghidra do.
  The tint is drawn, not stored in the database. Edit → Plugins → MCRIT4IDA Clear Match Coloring
  removes it, and closing MCRIT does too.
- IDA: on a dark theme the score colors in the tables are tints over the table background, as in
  Binary Ninja and Ghidra, instead of the light theme's colors.

### Changed

- IDA and Binary Ninja: the tables look and behave like the hosts' own lists: no row numbers or
  grid lines, the whole row selected, long texts cut with an ellipsis instead of wrapped,
  scrolling by pixels. In Block Scope, Function Scope and the Sample Match Summary the rows are
  one text line high, the headers are aligned with their columns, and the columns are fitted to
  their contents, at most 280 px wide, and can be dragged; the Sample Match Summary no longer
  squeezes every column into the window. Filling these tables no longer measures every cell
  through Qt, which was most of the time a function with many blocks took to show.
- Binary Ninja: the values the tables show as `0x...`, addresses and block hashes, use Binary
  Ninja's code font.
- IDA and Binary Ninja: dialog buttons are in the platform's order, e.g. Cancel before OK on
  macOS, and Return presses OK in the YARA String Builder instead of Copy Escaped Bytes; the
  YARA rule shows in Binary Ninja's code font, in IDA in the system's fixed-width font, instead
  of Courier; the Function Overview's score threshold has a label; tab titles a narrow dock cuts
  short have tooltips.
- Ghidra: the tables are Ghidra's own (`GTable`): its header with sort marks and the column menu,
  sorting on several columns, its row colors and fonts, and its copy and export actions. The
  dialogs are Ghidra dialogs with its button row, opened over the tool and closed by Escape.
- Ghidra: a Settings button on the MCRIT toolbar opens Tool Options on the MCRIT page; when the
  dialog closes, a changed token, username, timeout or server is picked up as in the other two.
- IDA and Binary Ninja: new toolbar and tab icons from one set (Lucide, plus the YARA mark from
  YARA-X), each tab with its own icon; credits and licences are in `icons/NOTICE.md`. The toolbar
  icons are 24 px in both (IDA drew them at 32 px).

### Fixed

- Block Scope: with Filter out Library Matches off, the headline counted families and samples
  without library matches but functions with them. It now counts all three without them.
- YARA String Builder: wildcards used Intel escaping for every architecture, so on AArch64, for
  example, branch targets kept their exact bytes. The escaping now follows the report's
  architecture; one without an SMDA escaper keeps its raw bytes. Copy Escaped Bytes falls back to
  raw bytes like the rule text when escaping fails, instead of copying nothing.
- IDA: importing labels counted names IDA refused as imported; they count as skipped now, and
  applying a single label says whether it was accepted.
- IDA and Binary Ninja: when re-exporting the report failed, Export and Upload raised an error and
  dropped the converted report; they keep the report and say that the export failed.
- IDA and Binary Ninja: the toolbar and tab icons take the theme's text color, also after a theme
  change, so they are visible on dark themes; disabled toolbar icons show dimmed instead of almost
  black.
- IDA 9.0: importing labels, and every other change the plugin makes to the database, failed with
  a `TypeError`, because IDA 9.0 takes its undo points in another form than later versions do.
- An API token, username or server saved with a leading space or a trailing newline made every
  request fail, and the error in the activity line quoted the value, the token included. The
  three are used without that whitespace now.
- With live queries off, changing Filter out Library Matches cleared a query made with the query
  button and showed "Live ... Queries are deactivated"; it refreshes the shown query instead.
- IDA and Binary Ninja: changing Min. Score or Min. Size before Convert raised an error.
- Block Scope: when block queries failed, e.g. on a timeout, the blocks without an answer showed
  as blocks without matches. The headline says that the tables are incomplete; with Live Block
  Queries on, the next cursor move in the function asks again. While a query runs, the headline
  says so, as Function Scope does.
- IDA and Binary Ninja: importing a label that contains `|` cut it off at that character.
- The question whether to upload changed function names on close also came up for named functions
  the report does not hold, such as Binary Ninja's import stubs, which no upload can add.
- A TLS or proxy error was reported as "server unreachable"; the activity line names it now.
- The activity line for a job query and for a new matching job named the session's sample instead
  of the one asked for, and failed when the session had none.
- A server URL ending in `/` sent requests to `//<endpoint>`. A negative request timeout meant no
  limit; it falls back to the default of 10 seconds, and 0 still means no limit.
- Exporting the SMDA report to a path that cannot be written raised an error; the activity line
  says that the export failed.
- IDA: Convert and Export ran on the same four workers as the server requests, so with requests
  stuck on a server that does not answer they waited too. They run on a thread of their own.
- IDA: a connection check that answered after MCRIT was closed updated the closed window.
- Block Scope: with Live Block Queries on, moving the cursor to another block of the same function
  left the lower table on the block of the last query; it follows the cursor now.
- After a failed Convert the family and sample lists were still downloaded, which also made a later
  server change wait for the plugin to be reopened.
- The matches kept for functions and blocks already visited grew for as long as the session ran;
  the oldest are dropped beyond 256 functions and 16384 blocks and asked for again on a revisit.
- Binary Ninja: Clear Stored API Token left open sidebars sending the cleared token (a sidebar
  waiting to switch servers still keeps its current server's token until it is reopened); closing one
  tab of a file removed the match tint from its other tabs; the cursor of another tab of the same
  file could drive a sidebar; a setting Binary Ninja refused was dropped without a message.
- Binary Ninja: the "MCRIT Matches" render layer walked every graph and linear view line of every
  file even with no tint set.
- Uploading changed function names when a file closes blocked the tool until the server answered,
  for good with a request timeout of 0. The upload now waits behind the tool's own dialog with a
  Cancel button: IDA's wait box, Binary Ninja's progress dialog, a Ghidra task dialog.
- IDA: the wait box shown while the database is read for Convert, Upload and Export has a Cancel
  button.
- Function Scope: a query the server did not answer left "Querying matches..." in place and was not
  asked again while the cursor stayed in the function. It says that the query failed; the query
  button asks again, and with Live Function Queries on so does the next cursor move in the
  function. Asking for a function again while its request runs, e.g. by changing Min. Score, no
  longer starts a second request; the query button and changed connection settings still do.
- A second Convert exported the database again and threw the result away; it replaces the report
  now, keeping the family, version and library flag, so later queries see renamed functions.
- A background job that keeps failing, such as one live query per cursor move, opened a warning
  dialog each time; within 30 seconds of one dialog, further failures of the same kind of job go
  to the console.
- A number setting that is not a whole number fell back to its default without a word; the console
  names the setting once.
- Ghidra: the sessions and reports of a CodeBrowser stayed in memory after it was closed, until
  Ghidra exited.
- Ghidra: the extension ZIP carried the Qt widgets of the IDA and Binary Ninja plugins.
- Ghidra: a remote CFG that could not be drawn was only reported in the console.
- Ghidra: a thunk showing its import's name, e.g. `CloseClipboard`, counted as unnamed, so
  importing labels for unnamed functions renamed it and the export left its name out.
- Ghidra: a label chosen in the Function Overview while more labels arrived could be written into
  another row; the open choice is dropped when the table refills.
- Ghidra: closing the MCRIT window while the family chooser or the job list was about to open left
  Convert, Upload and Export answering that a report was still being built.
- Ghidra: running `MCRIT.py` again within five seconds left PyGhidra keeping every later script's
  modules loaded; opening MCRIT with the cursor in an overlay or external address took that
  offset for a function in the program's own address space.

## [2.1.1] - 2026-10-15

### Fixed

- IDA: with Live Function Queries on, moving to another function, e.g. by double clicking it in
  a list, could freeze IDA for good. The live query started inside IDA's cursor-settle timer and
  registered a second IDA timer there, a call IDA 9.4 never returns from. Results of MCRIT
  requests now reach IDA's main thread through a queued Qt signal instead, so no request
  registers an IDA timer. Introduced in 2.1.0.

## [2.1.0] - 2026-10-15

### Added

- Binary Ninja: opening a matched function's graph, or a block match's function, now also tints the
  matched basic blocks of the local function in Binary Ninja's own graph and linear views,
  including HLIL and Pseudo-C, through the "MCRIT Matches" render layer (on by default; switch it
  off in the view's render layer menu). Lines you highlighted yourself keep their highlight. The
  tint stays until another graph is opened or "MCRIT\Clear Match Coloring" is run.

### Changed

- Binary Ninja: uploading the report, Function Scope and Block Scope queries, and fetching a
  matching result run off the UI thread, so a slow or unreachable MCRIT server no longer freezes
  Binary Ninja. A live query answered after the cursor moved to another function is cached but not
  shown. Results already cached show at once. Upload and Get Match Result are disabled while their
  request runs, and a failed request shows a warning.
- The bundled MCRIT client has the interface of MCRIT 1.15.0's client: `sample_group_only` only
  on the cross compare, the raising error modes, a default connect timeout, the job selectors of
  `getQueueData`, `getQueueCount` and the unique-block parameters. The plugin sets its own
  timeout, so requests behave as before. Since 1.12.0's client it also treats a 2xx whose body is
  not JSON, such as a proxy's login page, as a failed answer instead of raising a JSON error;
  `awaitResult` raises `JobFailedError` for a job that ends without a result; `modifyFamily` takes
  `actors` and sends JSON; the matching requests take `shortlist_size`, `band_df_cutoff` and
  `preset`; and `getJobCount` and `deleteQueueData` encode their query strings.
- Binary Ninja: "Fetch labels for matches" also runs off the UI thread; on a result with 150,000
  matched functions it froze Binary Ninja for about a minute.
- The Function Overview renders large results about ten times faster: it sizes its rows once
  instead of row by row, and a new result or filter click renders the table once instead of two or
  three times.
- Binary Ninja: MCRIT requests show in the status bar as background tasks named after what they
  do, such as "MCRIT: fetching labels for 2000 of 151306 matched functions", like Binary Ninja's
  own analysis tasks. The plugin's log messages go to the log of the file they concern.
- Requests to the MCRIT server reuse their connection instead of opening a new one each time, also
  when many run at once, and Block Scope looks up a function's block hashes eight at a time. Against
  a remote server, the block lookups for a function with 166 distinct block hashes took 6 seconds
  instead of 166.
- "Fetch labels for matches" asks the server for 2,000 functions first, then 50,000 at a time, best
  matches first, and shows the labels of each chunk as it arrives instead of after the last one. A
  failed chunk stops the fetch, and the next click asks only for the functions not fetched yet; a
  click after a complete fetch asks for all of them again.
- Opening the graph of a function or block match fetches the remote function off the UI thread on
  Binary Ninja, and takes its sample from the sample list already downloaded instead of asking the
  server again. For a 3,955-instruction match against mcrit.malpedia.io, Binary Ninja froze for
  about 3.5 s; the click now returns at once and the graph opens after about 2.1 s. A second double
  click on a match whose graph is still being fetched is ignored, and a failed fetch keeps its
  reason in the activity line.
- The Function Overview keeps its rows in a table model and paints the label drop-downs, instead of
  creating a combo box for every row. A filter click on a synthetic result of 20,000 functions
  takes about one second instead of two minutes. A drop-down opens when its cell is clicked or
  with the edit key (F2, Return on macOS), and the label column sorts by score, then label. The
  matches of a result are grouped by function once, and each filter is aggregated once for the
  current threshold, so with 221,000 matches over 705 functions clicking through the filters takes
  about 0.15 s instead of 3 to 4 s.
- Choosing a matching job asks the server for the jobs that mention the sample, instead of
  downloading every job of the server and filtering them in the plugin.
- Convert no longer waits for the family and sample lists: they download in the background after
  the report is built, side by side instead of one after the other, and one download serves every
  widget that needs them. The family chooser for an unknown sample opens once they are here. On
  Binary Ninja, Convert also asks whether the server knows the sample in the background, which
  froze the UI for about 1.5 s against a remote server.
- IDA: uploads, Function and Block Scope queries, matching results, label fetches and remote
  graphs run on worker threads too, so a slow or unreachable MCRIT server no longer freezes IDA.
  Answers that arrive after the MCRIT form was closed are dropped, and a failed request is reported
  in a warning. Live queries wait until the cursor has rested for 150 ms, as on Binary Ninja.
- Convert asks the server whether it knows the sample after the export instead of during it, so on
  IDA the wait box no longer waits for the server.
- A Function or Block Scope query that is still queued when the cursor has moved to another
  function is skipped instead of sent, and Block Scope stops looking up a function's block hashes
  once the cursor has left it.
- IDA: Convert exports through smda's IDAPython backend with cheaper per-instruction reads, also
  when the ida-domain package is installed, which smda would otherwise prefer. The report is
  unchanged; exporting a 3,668-function binary takes 3.3 s instead of 6.9 s. An import by ordinal
  that IDA cannot name is recorded as `#<ordinal>`, as the ida-domain backend does, where smda's
  IDAPython backend would fail the export.
- Each chunk of "Fetch labels for matches" updates the Function Overview from the matches of the
  newly labeled functions instead of all matches again; with 221,000 matches it took up to a second
  per chunk on IDA and now takes a fraction of that.
- Function Scope keeps its matches in a table model instead of an item per cell, so a function
  with 884 matches shows in about 0.2 s instead of 0.5 s on IDA, and so does the table of names
  from the matched functions. Double clicking a match and copying its sample's SHA256 no longer need
  the function id or sample id columns to be configured.
- Block Scope's block summary and block match tables are table models too. Their offset and hash
  columns sort by value instead of as text, which put 0x10 before 0x9, and the clicks no longer
  depend on which columns are configured.
- The Sample Match Summary's tables are table models too, and no longer measure the height of each
  row: for a result with 4,071 matched samples, showing them took 235 ms and clicking a family with
  1,956 samples 194 ms, and both now take a few milliseconds.
- The Function Scope and Block Scope tables size their columns to their first 100 rows instead of
  up to 1,000, which took most of the time a large table needed to show.
- IDA: Convert, Upload and Export no longer hold IDA for the whole export. Only reading the database
  runs on IDA's main thread, behind a short wait box; disassembling and hashing, about two thirds
  of the export, run in the background, as on Binary Ninja. The report is unchanged.
- With `use_smda_for_analysis` on, Convert no longer exports the disassembler's own analysis first
  just to compare function sets: the comparison now reads the disassembler's function list, and
  the export remains the fallback when SMDA's analysis yields no report.

### Fixed

- The bundled MCRIT client's `modifyFamily`, `modifySample`, `requestMatchesForMappedBinary` and
  `requestMatchesForUnmappedBinary` raised `TypeError` on every call: they passed the request body
  positionally to the client's request wrappers, which take it only by keyword.
- Choosing a matching job missed a sample that was not a job's first sample, such as the second
  sample of a sample-vs-sample comparison or one of the samples a cross compare matches against.
  Jobs are now matched on the samples they name instead of on their parameters as text, so a
  matching threshold equal to the sample id no longer counts either.

## [2.0.0] - 2026-09-28

### Added

- IDA releases are now cut by pushing an `ida-vX.Y.Z` tag (formerly `vX.Y.Z`), gated on the
  version strings, this file and CI, with pre-release tags (`ida-v1.2.0rc1`) marked as such. See
  [RELEASING.md](RELEASING.md).
- Binary Ninja support from the same repository: a native sidebar with the same toolbar and tabs as
  in IDA, SMDA reports exported from Binary Ninja's own analysis, settings under Settings → MCRIT
  with the API token kept in the system keychain, label import as one undo step, and remote CFGs as
  graph reports. Requires Binary Ninja 6.0 (build 10601) and is released separately through the
  extension manager; see `RELEASING.md`.
- The start message shows the core commit the plugin was built from, so a report names the exact
  code a user runs.

### Changed

- A repository checkout is no longer an IDA plugin directory; install the packaged ZIP, through
  HCLI or by hand. This is why this release is 2.0.0. The ZIP layout is unchanged
  (`ida-plugin.json` and `ida_mcrit.py` at the root), and existing settings keys still apply.
  Inside, the code moved into one `mcrit_plugin` package shared by both plugins.
- IDA releases are never marked as the latest GitHub release, so the Binary Ninja extension manager
  always reads the Binary Ninja release.
- `ida-plugin.json` names the repository's new home, https://github.com/familiary/mcrit-plugin.
- Cursor tracking in the Hex-Rays pseudocode view reads the current function from the open view
  instead of decompiling it again.
- In IDA, the SMDA export runs behind a wait box, and a failed export shows a warning and logs
  the traceback to the Output window instead of raising out of the button handler.
- A failed request to the MCRIT server says why (timed out, server unreachable, request error)
  instead of reporting a connection error, and an unexpected error logs its traceback.
- The upload offered on close sends the converted report with the current function names patched
  in, instead of exporting the database again, so closing never re-runs the analysis. Functions
  created after the last Convert are not in that upload, and a name reset to the default keeps
  its previous name there; convert again to include them.
- In IDA, a label import is one undo step instead of one per function, and applying a label from
  the Function Scope table is an undo step of its own.
- The automatic label fetch (`overview_fetch_labels_automatically`) asks only for matched functions
  it has not asked about yet; the Fetch Labels button still fetches labels for all of them.
- The activity line shows the local time instead of a UTC timestamp.
- Copying uses Qt's clipboard instead of the bundled `pyperclip`. On Linux without a clipboard
  manager, copied text is lost when IDA or Binary Ninja exits.
- Block Scope leaves blocks below the minimum size out of its queries, so their matches no longer
  count in the header totals.
- A failed Function Scope query clears the table and says so, instead of leaving the previous
  function's matches in place.
- The release history moved out of `README.md` into this file; the entries below are unchanged.
- CI and the release workflow run on Python 3.12, the floor MCRIT (since 1.10.0) and MCRITweb
  require; `smda` still supports 3.11 and plans to drop it. IDA 9 bundles 3.12 alongside 3.11;
  nothing in the plugin needed 3.12.
- The IDA integration workflow now ends in a "Licensed IDA result" check that reports when the
  licensed job could not run (a pull request from a fork, or missing licence secrets) and says
  why, instead of the job silently reporting `skipped` and the pull request looking green. It
  warns rather than fails, because a fork cannot obtain the licence secrets; a genuine failure of
  the licensed job is still red on that job.
- Binary Ninja: SMDA reports are exported through SMDA's own `smda.binja` package instead of a
  copy of the exporter carried here, so the exporter is versioned with the report format it
  produces. The Binary Ninja plugin requires `smda>=4.9.0`; the IDA plugin's requirement is
  unchanged.
- Binary Ninja: ELF and Mach-O reports record the entry point relative to the base address, as
  native SMDA reports and IDA exports do; the copy recorded an absolute address. PE reports are
  unchanged, since their entry point was already an RVA.
- Binary Ninja: thunks named `j_sub_…` count as unnamed, as they do in `smda.binja`. The report
  leaves their names out, and label import may name them. IDA keeps treating its `j_` thunk names
  as names.
- Binary Ninja: the offline bundle is built for Python 3.11 to 3.13, since SMDA 4.9.0 needs 3.11
  or newer.

### Removed

- The `sample_group_only` setting. MCRIT takes it for neither a matching job nor a function query,
  so with it on every matching job and every Function Scope query failed, and MCRITweb drops it.
  A value stored by an earlier version stays in `ida-config.json` and is ignored.

### Fixed

- Releases get their Windows offline dependency bundles again. The bundle workflow listened for
  published releases, which a release created by the release workflow never triggers, so 1.1.7
  to 1.1.10 shipped without them; the release workflow now calls it directly.
- Function and Block Scope showed "unknown" for every sample hash when the sample list could not
  be fetched at Convert. They fetch it again, and say "Remote family/sample info unavailable" when
  that fails too.
- The Sample Match Summary was not refreshed after a result was fetched, and its PicHash and
  MinHash columns were swapped.
- The Function Overview kept the score range of the first result it showed.
- After sorting the Function Overview, Import Labels applied each label to a different function,
  and after sorting the result chooser loaded a different job than the one selected.
- Function Scope queried functions of exactly 10 instructions, which MCRIT does not MinHash and
  answers with a server error; it now needs more than 10.
- Cursor moves before Convert were ignored, so Query Current Function and Query Current Block
  right after Convert found no current function until the cursor moved again.
- A failed PicBlockHash query read as "no matches" for the rest of the session. It is retried on
  the next visit, and the rest of that visit's lookups are skipped instead of each waiting out the
  same timeout.
- A failed job query opened the result chooser, which then said no matching results existed.
- Sample Info kept showing a family picked for an earlier result even when the next result has no
  match in it; it falls back to the best family then.
- The hover hint of the IDA graph view showed a placeholder text; it shows the block's offset.
- `config_override.json` applied only when the settings store failed, which with ida-settings is
  never, since every key has a declared default. It now takes precedence over the settings store,
  so check an existing copy: every key in it applies. The plugin prints the keys it forces when it
  loads, the template in the IDA ZIP shows two example keys instead of all of them, and boolean
  values given as strings are read as their value (only `sample_group_only` was converted before,
  so `"false"` switched any other option on).
- Block Scope said "Live Function Queries are deactivated" when its own live queries were off.
- Sorting Function Scope's match table by offset raised an exception inside Qt's sort, because the
  offsets are hex; under PySide6 6.11 that crashes the Python process. Offsets now sort by value.
- Converting with SMDA selects SMDA's `aarch64` backend for AArch64 databases instead of `arm`,
  which SMDA does not have. Other non-x86 architectures still fail, since SMDA does not support
  them.

### Security

- The offline-dependency workflow no longer expands the release tag inside its scripts (a tag
  name is attacker-influenced text in a workflow that runs with write permissions) and no longer
  keeps the checkout's credentials on the runner.

## [1.1.10] - 2026-09-16

### Fixed

- Function Scope returning no matches for every function after the first, on SMDA 4.8 and later.
  `SmdaReport.getFunctions()` caches its result there, and the plugin reused a single outline
  report across queries while only swapping its `xcfg`, so every query after the first
  re-submitted the first function. A fresh outline is now built per query.
- The outline now follows a replaced local report, so an upload after renaming no longer carries
  the previous report's metadata.

## Older releases

Recorded as they were written in the README at the time, newest first.

### v1.1.9 (2026-08-04)
- Matching reports now load ~7x faster (2.08s -> 0.29s on a 220k-match report), as the bundled minimcrit `MatchingResult.fromDict` no longer deep-copies the match lists for filtering. They are derived lazily as shallow copies on first access instead, mirroring the change in MCRIT 1.5.3.
- Added `MatchingResult.resetFilters()`, so a report can be re-filtered without accumulating previous filters.

### v1.1.8 (2026-07-15)
- Isolated MCRIT4IDA loggers by configuring them with their own handler instead of relying on IDA's shared root logger.
- Stopped bundled minimcrit modules from calling `logging.basicConfig()` at import time.
- Added a regression test for the case where another IDA plugin has already configured the root logger.

### v1.1.7 (2026-05-11)
- Better guarding of remote metadata
- Extensive testing for config parsing and McritClient communication
- Expose sample-group-only matching setting

### v1.1.6 (2026-03-23)
- Updated HCLI-facing plugin metadata for release packaging, including the `1.1.6` version, `IDA 9.0+` minimum, repository URL, and request-timeout setting.
- Added repo-local packaging and validation scripts for metadata sync, settings sync, Ruff checks, and minimal plugin ZIP creation.
- Added validation/release GitHub Actions to lint both the repo and packaged ZIP, publish `mcrit-ida-<version>.zip`, and attach offline dependency bundles to published releases.
- Switched the offline dependency workflow to run from published releases so wheelhouse bundles attach to the canonical release instead of tag pushes alone.
- Expanded the README with first-time HCLI setup, local ZIP installs, headless configuration examples, and manual installation steps without HCLI.

### v1.1.5 (2026-02-27)
- Added configurable MCRIT request timeouts via `mcrit_request_timeout` and aligned numeric setting defaults with the plugin settings metadata.
- Refactored `McritClient` HTTP calls through shared request helpers and added centralized timeout support via `setTimeout()`.
- Moved the initial server connection check off the UI thread and improved startup status reporting.
- Added architecture-aware SMDA backend selection with logging and fallback handling during IDB-to-SMDA conversion.
- Hardened `McritInterface` connection error handling and UI-thread dispatch for background updates.
- Guarded remote metadata lookups and empty/missing response data in `BlockMatchWidget`, `FunctionMatchWidget`, and `SampleInfoWidget` to avoid crashes when server state is incomplete.
- Added safety checks before applying labels in `FunctionOverviewWidget` when no label column is configured or no labels have been fetched.
- Fixed job dialog preselection when the selected row index is `0`.
- Removed the custom graph close action from `SmdaGraphViewer` to avoid the `AttributeError` path there.
- Cleaned up vendored `pyperclip` compatibility handling for newer Python versions and removed stray debug/formatting issues from the batch.

### v1.1.4 (2026-01-30)
- added Github action to build dependency packages to facilitate installation in offline environments.
- Removed the mcrit package dependency by internalizing McritClient and required DTOs.
- Restored plugin hotkey handler and added a close action to the graph context menu.
- Improved resilience for missing or empty match data and guarded SMDA import paths.
- Hardened UI flows around function labels and form handling.
- Dev/CI: Added Ruff config + GitHub Action and reformatted the codebase.

### v1.1.3 (2026-01-28)
- Significantly improved usablity of FunctionOverviewWidget by being able to deconflict multiple candidate labels.

### v1.1.2 (2026-01-19)
- Optionally use SMDA as backend analysis engine (consistency towards MCRIT server), even when in IDA Pro.

### v1.1.1 (2026-01-15)
- Now coloring results in BlockMatch (by frequency) and FunctionMatch (by score) widgets
- Can now display offsets of matched functions in FunctionMatchWidget

### v1.1.0 (2025-12-30)
- Full HCLI Plugin Manager support.
- Migrated configuration to `ida-settings`.
- Code quality improvements.
- Strict HCLI compliance.

### v1.0.0 (2025-12-22)
- Initial standalone release.
- IDA 9.2 (PySide6) compatibility.

[Unreleased]: https://github.com/familiary/mcrit-plugin/compare/ida-v2.1.1...HEAD
[2.1.1]: https://github.com/familiary/mcrit-plugin/compare/ida-v2.1.0...ida-v2.1.1
[2.1.0]: https://github.com/familiary/mcrit-plugin/compare/ida-v2.0.0...ida-v2.1.0
[2.0.0]: https://github.com/familiary/mcrit-plugin/compare/v1.1.10...ida-v2.0.0
[1.1.10]: https://github.com/familiary/mcrit-plugin/compare/v1.1.9...v1.1.10
