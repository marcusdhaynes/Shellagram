# Shellagram stable channel draft

Package `com.shellagram.offline.viewer.stable` installs alongside the catalog preview. It is not an
upgrade for the original package. No Internet, installer, storage, or account access
is added. A store or device administrator must own update distribution separately.
Do not uninstall or modify the preview as part of setup.

Push qualification creates one temporary signing key, builds versions 1 and
2, and performs a conventional Android 15 ADB replacement with the same
certificate and a synthetic sandbox marker. The fixture APKs are not uploaded
or offered to users. This is not zero-touch or device-store verification.

The opt-in signing job requires an approved `android-signing` environment and
user-provisioned private signing input plus expected public SHA‑256 certificate.
When this workflow is adopted, use a centrally allocated increasing version
code; Android enforces monotonic update eligibility. Build candidates are only
CI artifacts. No release or install is initiated by CI. Draft-only
`workflow_dispatch` will not be available until platform configuration admits
this workflow; no production signing input is present or requested here.
