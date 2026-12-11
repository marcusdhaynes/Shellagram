# Shellagram local Android preview
This is the local file viewer subset of Shellagram. It reads one user-selected
Telegram Desktop JSON export, up to 16 MiB, once the viewer consents. Supports
single-chat or bundled message text and search. Only the consent preference is
saved; current content is held in memory and dropped on revoke/close. ZIP,
attachments and other import types are not included. No Telegram sign-in,
session access, automation, credentials, endpoints, network permission, native
JS bridge, or public release. Android 8+ with an up-to-date System WebView.
