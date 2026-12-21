# Smart TV
- Android TV / Google TV: REAL - same APK, LEANBACK_LAUNCHER, ?sur-tv=1 layout hook.
- Samsung Tizen: web app package config in tizen/ (config.xml + hosted app pointing
  at SUR bundle). Building .wgt needs Tizen Studio + Samsung certificate account;
  not achievable on this VM / without account. Prepared, NOT built.
- LG webOS: appinfo.json prepared; .ipk needs webOS SDK + LG developer account.
- Fallback all TVs: browser companion (console/tv-companion.html), controller/D-pad.
