# Safari-compatible fixture QA candidate

A separate, offline, trusted self-contained HTML verification lane. It does not
replace the production Ptah A11 Chromium provider or confer provider admission.

## Use
Run `node adapters/safari-qa/safari-qa.mjs request.json runtime.json` using
operator-owned local configuration. Request fields:
- absolute local HTML path (max 5 MiB) and fresh output directory;
- profiles: iPhone 11, iPhone 11 landscape, iPhone 13, iPhone 13 landscape,
  iPhone 13 Mini, iPhone 13 Mini landscape;
- optional legacyIos14 (iPhone 11 profiles only): UA identity reference, NOT iOS 14 engine;
- selectors to verify visible; ordered actions click, fill, visible, enabled,
  disabled, text (substring).
- report and PNGs carry fixture/runtime identity and check outcomes.

Runtime configuration: playwrightPackage (absolute package.json path),
playwrightVersion, webkitRevision, launcher, launcherSha256, browserBinary,
browserSha256. Operator selects and verifies runtime; request cannot override
executables or launch flags. Do not expose this CLI as an untrusted remote API.
Offline context, HTTP and WebSocket interception, no permissions, service workers
or downloads. This is not an OS sandbox.

## KRATOS qualification / recovery
Existing Playwright 1.62.0 and WebKit 2336 / observed 26.5 WPE were reused.
Runtime descriptor, verified local launcher and test evidence are at:
`.workspace/workspaces/oracle-rd1-review-20261129/` in the Ptah project root.
See ptah-safari-runtime.json, ptah-iphone11-request-frozen.json,
ptah-iphone11-qa-frozen/report.json. Runtime fixture references retained NoTVerse
libraries and three local Ubuntu dependency extracts; no system install.
Do not copy or delete the original donor or V Lab files.

Lab reference: G124 iPhone 11 genuine iOS 14.0 (18A373), Home and Settings
accepted; Safari and networking not qualified. Nothing was extracted from
the Apple guest. A future native Safari bridge needs its own qualified input,
delivery, isolation, and evidence contract. WPE reports zero native touch points;
synthetic gestures are not proof of native multitouch, keyboard, or historic Safari.

Tests: `node --test adapters/safari-qa/tests/safari-qa.test.mjs`.
