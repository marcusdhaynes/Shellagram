# Shellagram Desktop 005 (development preview)

The desktop launcher opens the official Telegram Web messaging client inside the Shellagram window. It does not use the old identity-only OAuth portal and does not redirect to an external browser. The local backup library is a separate, explicitly selected view and cannot read Telegram cookies, account credentials, sessions or chats.

## Run from the repository root
Requires Node.js and npm. Check out desktop/005, then:

    npm install --prefix desktop
    npm run check --prefix desktop
    npm start --prefix desktop

Use Telegram's own sign-in controls. The official client handles account verification and session persistence in a dedicated local browser profile. View > Local backup library opens the offline reader for files you select yourself. No automatic Telegram extraction, remote file access or upload is implemented. Use Telegram's own logout to end your session.

This is source code, not a signed installer. Runtime testing, packaging and platform-specific validation are outstanding. GitHub Pages remains the offline reader; this launcher is a separate desktop option for Windows, macOS and Linux. The additional Electron runtime makes it larger than the browser-only build. Microphone/camera/notification permissions and external navigation are disabled in this initial preview.

## Acceptance checks
- First launch opens official Telegram in the same window, no credential input controlled by Shellagram.
- Test QR and phone-number routes and applicable two-step verification with an authorized test account.
- Close and reopen; verify session is retained locally when Telegram permits.
- Switch to the backup reader; verify that it cannot access Telegram data and requires explicit file selection.
- Verify logout, network interruption, reconnect, and keyboard navigation.
- Verify package on each intended OS before release.
