/* zero-cookie-analytics: ~1.5 KB privacy-first browser tracker (no cookies, sendBeacon) */
(() => {
  if (navigator.webdriver) return;

  const ENDPOINT = '/api/track';
  const SID_KEY = 'zca_sid';
  const TS_KEY = 'zca_ts';
  const SESSION_TTL = 30 * 60 * 1000;

  function getSid() {
    const now = Date.now();
    try {
      const prev = localStorage.getItem(SID_KEY);
      const ts = Number(localStorage.getItem(TS_KEY) || 0);
      if (prev && now - ts < SESSION_TTL) {
        localStorage.setItem(TS_KEY, String(now));
        return prev;
      }
      const fresh = Math.random().toString(36).slice(2, 10) + now.toString(36);
      localStorage.setItem(SID_KEY, fresh);
      localStorage.setItem(TS_KEY, String(now));
      return fresh;
    } catch (_) {
      return Math.random().toString(36).slice(2, 14);
    }
  }

  const sid = getSid();
  const startedAt = Date.now();
  const params = new URLSearchParams(window.location.search);
  const utm = params.get('utm_source') || '';
  const ref = document.referrer || '';

  let maxScroll = 0;
  let interacted = false;

  function updateScroll() {
    const doc = document.documentElement;
    const total = doc.scrollHeight - window.innerHeight;
    if (total <= 0) return;
    const pct = Math.min(100, Math.max(0, Math.round((window.scrollY / total) * 100)));
    if (pct > maxScroll) maxScroll = pct;
  }

  function markHuman() {
    interacted = true;
    updateScroll();
  }

  ['pointerdown', 'keydown', 'scroll', 'touchstart'].forEach((evt) => {
    window.addEventListener(evt, markHuman, { passive: true });
  });

  function send(beacon) {
    const payload = JSON.stringify({
      sid,
      path: window.location.pathname,
      ref,
      utm,
      dur: Math.round((Date.now() - startedAt) / 1000),
      scroll: maxScroll,
      interacted,
    });
    if (beacon && navigator.sendBeacon) {
      navigator.sendBeacon(ENDPOINT, new Blob([payload], { type: 'application/json' }));
    } else {
      fetch(ENDPOINT, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: payload, keepalive: true }).catch(() => {});
    }
  }

  // Initial ping after short delay to skip instant headless bounces
  setTimeout(() => send(false), 1800);

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') send(true);
  });
  window.addEventListener('pagehide', () => send(true));
})();
