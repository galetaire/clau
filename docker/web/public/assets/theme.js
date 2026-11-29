'use strict';

// Light and dark theme, as in Castell, Dit and Arrel. Runs in <head>, before
// the page draws (a separate file: the Content-Security-Policy allows no inline
// scripts). A theme chosen with the toggle, saved in this browser, wins;
// otherwise Clau follows the system setting, also when it changes.
(function () {
  var KEY = 'clau-theme';
  var root = document.documentElement;
  var saved = function () {
    try {
      var theme = localStorage.getItem(KEY);
      return theme === 'light' || theme === 'dark' ? theme : null;
    } catch (e) {
      return null;
    }
  };
  var system = function () {
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  };
  root.dataset.theme = saved() || system();

  var ICONS = {
    moon: '<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  };

  // Every [data-theme-toggle] button shows what it switches to
  function show() {
    var dark = root.dataset.theme === 'dark';
    var buttons = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < buttons.length; i++) {
      // Fixed markup only: the icons are constants above
      buttons[i].innerHTML = '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">' + ICONS[dark ? 'sun' : 'moon'] + '</svg>';
      buttons[i].appendChild(document.createTextNode(dark ? 'Light mode' : 'Dark mode'));
    }
  }

  document.addEventListener('click', function (event) {
    var button = event.target.closest && event.target.closest('[data-theme-toggle]');
    if (!button) return;
    var theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
    root.dataset.theme = theme;
    try {
      localStorage.setItem(KEY, theme);
    } catch (e) {
      // private window or blocked storage: the choice lasts until the page closes
    }
    show();
  });

  if (window.matchMedia) {
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', function () {
      if (saved()) return;
      root.dataset.theme = system();
      show();
    });
  }
  document.addEventListener('DOMContentLoaded', show);
})();
