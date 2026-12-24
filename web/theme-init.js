// Runs before first paint (classic blocking script in <head>): applies the stored theme choice so
// the page never flashes the wrong theme while the app modules load. app.js keeps it in sync.
(function () {
  try {
    var v = localStorage.getItem('noc.theme');
    if (v === 'light' || v === 'dark') document.documentElement.setAttribute('data-theme', v);
  } catch (e) { /* storage unavailable: follow the system theme */ }
})();
