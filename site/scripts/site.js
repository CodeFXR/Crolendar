(function () {
  "use strict";

  var STORAGE_KEY = "crolendar-theme";
  var root = document.documentElement;

  function applyTheme(theme) {
    root.setAttribute("data-theme", theme);
    var toggle = document.querySelector("[data-theme-toggle]");
    if (toggle) {
      var isLight = theme === "light";
      toggle.setAttribute("aria-pressed", String(isLight));
      toggle.setAttribute(
        "aria-label",
        isLight ? "Switch to dark theme" : "Switch to light theme"
      );
      var label = toggle.querySelector("[data-theme-label]");
      if (label) {
        label.textContent = isLight ? "Dark mode" : "Light mode";
      }
    }
  }

  function initTheme() {
    var saved = null;
    try {
      saved = localStorage.getItem(STORAGE_KEY);
    } catch (_) {
      saved = null;
    }
    if (saved === "light" || saved === "dark") {
      applyTheme(saved);
    } else {
      applyTheme(root.getAttribute("data-theme") === "light" ? "light" : "dark");
    }

    var toggle = document.querySelector("[data-theme-toggle]");
    if (toggle) {
      toggle.addEventListener("click", function () {
        var next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
        applyTheme(next);
        try {
          localStorage.setItem(STORAGE_KEY, next);
        } catch (_) {
          /* ignore storage restrictions */
        }
      });
    }
  }

  function initTablists() {
    var groups = document.querySelectorAll("[data-tabs]");
    groups.forEach(function (group) {
      var tabs = Array.prototype.slice.call(
        group.querySelectorAll('[role="tab"]')
      );
      if (!tabs.length) return;

      function activate(tab, focusTab) {
        tabs.forEach(function (t) {
          var selected = t === tab;
          t.setAttribute("aria-selected", String(selected));
          t.setAttribute("tabindex", selected ? "0" : "-1");
          var panelId = t.getAttribute("aria-controls");
          var panel = panelId ? document.getElementById(panelId) : null;
          if (panel) {
            panel.hidden = !selected;
            if (selected) {
              var lazyImg = panel.querySelector("img[data-src]");
              if (lazyImg && !lazyImg.getAttribute("src")) {
                lazyImg.setAttribute("src", lazyImg.getAttribute("data-src"));
              }
            }
          }
        });
        if (focusTab) {
          tab.focus();
        }
      }

      tabs.forEach(function (tab, index) {
        tab.addEventListener("click", function () {
          activate(tab, false);
        });
        tab.addEventListener("keydown", function (event) {
          var nextIndex = null;
          if (event.key === "ArrowRight" || event.key === "ArrowDown") {
            nextIndex = (index + 1) % tabs.length;
          } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
            nextIndex = (index - 1 + tabs.length) % tabs.length;
          } else if (event.key === "Home") {
            nextIndex = 0;
          } else if (event.key === "End") {
            nextIndex = tabs.length - 1;
          }
          if (nextIndex !== null) {
            event.preventDefault();
            activate(tabs[nextIndex], true);
          }
        });
      });
    });
  }

  function initCopyButtons() {
    var live = document.getElementById("copy-live-region");
    var buttons = document.querySelectorAll("[data-copy-target]");
    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var targetId = btn.getAttribute("data-copy-target");
        var source = targetId ? document.getElementById(targetId) : null;
        if (!source) return;
        var text = source.textContent.trim();

        function markCopied() {
          var original = btn.getAttribute("data-copy-label") || "Copy";
          btn.setAttribute("data-copied", "true");
          btn.textContent = "Copied";
          if (live) {
            live.textContent = "Command copied to clipboard.";
          }
          window.setTimeout(function () {
            btn.removeAttribute("data-copied");
            btn.textContent = original;
          }, 1800);
        }

        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(markCopied).catch(function () {
            /* fallback ignored if clipboard blocked */
          });
        }
      });
    });
  }

  function initDocsFilter() {
    var input = document.getElementById("docs-filter");
    if (!input) return;
    var sections = Array.prototype.slice.call(
      document.querySelectorAll("[data-doc-section]")
    );
    var empty = document.getElementById("docs-empty");
    var resetBtn = document.getElementById("docs-filter-reset");
    var status = document.getElementById("docs-filter-status");

    function applyFilter() {
      var query = input.value.trim().toLowerCase();
      var visibleCount = 0;
      sections.forEach(function (sec) {
        var hay = (sec.getAttribute("data-keywords") || "") + " " + sec.textContent;
        var match = !query || hay.toLowerCase().indexOf(query) !== -1;
        sec.hidden = !match;
        if (match) visibleCount += 1;
      });
      if (empty) {
        empty.hidden = visibleCount > 0;
      }
      if (status) {
        status.textContent = query
          ? visibleCount + " of " + sections.length + " sections match."
          : "";
      }
    }

    input.addEventListener("input", applyFilter);
    if (resetBtn) {
      resetBtn.addEventListener("click", function () {
        input.value = "";
        applyFilter();
        input.focus();
      });
    }
  }

  initTheme();
  initTablists();
  initCopyButtons();
  initDocsFilter();
})();
