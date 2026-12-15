(function () {
  "use strict";

  function initScrollHeader() {
    var header = document.querySelector("[data-scroll-header]");
    if (!header) return;
    var sentinel = document.querySelector("[data-header-sentinel]");

    function setVisible(visible) {
      header.setAttribute("data-visible", visible ? "true" : "false");
      if (visible) {
        header.removeAttribute("inert");
      } else {
        header.setAttribute("inert", "");
      }
    }

    if (sentinel && "IntersectionObserver" in window) {
      var observer = new IntersectionObserver(
        function (entries) {
          entries.forEach(function (entry) {
            setVisible(!entry.isIntersecting);
          });
        },
        { threshold: 0.05 }
      );
      observer.observe(sentinel);
    } else {
      function onScroll() {
        setVisible(window.scrollY > 120);
      }
      onScroll();
      window.addEventListener("scroll", onScroll, { passive: true });
    }
  }

  function initMobileMenu() {
    var toggle = document.querySelector("[data-menu-toggle]");
    var overlay = document.getElementById("mobile-menu");
    if (!toggle || !overlay) return;

    var closeBtn = overlay.querySelector("[data-menu-close]");
    var links = Array.prototype.slice.call(overlay.querySelectorAll("a"));

    function setOpen(open, restoreFocus) {
      toggle.setAttribute("aria-expanded", String(open));
      toggle.setAttribute(
        "aria-label",
        open ? "Close navigation menu" : "Open navigation menu"
      );
      overlay.hidden = !open;
      document.body.classList.toggle("menu-open", open);
      if (open) {
        if (closeBtn) {
          closeBtn.focus();
        } else if (links.length) {
          links[0].focus();
        }
      } else if (restoreFocus) {
        toggle.focus();
      }
    }

    toggle.addEventListener("click", function () {
      var isOpen = toggle.getAttribute("aria-expanded") === "true";
      setOpen(!isOpen, false);
    });

    if (closeBtn) {
      closeBtn.addEventListener("click", function () {
        setOpen(false, true);
      });
    }

    links.forEach(function (link) {
      link.addEventListener("click", function () {
        setOpen(false, false);
      });
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && !overlay.hidden) {
        event.preventDefault();
        setOpen(false, true);
      }
    });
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

  function initWorkflowDeck() {
    var deck = document.querySelector("[data-workflow-deck]");
    if (!deck) return;
    var cards = Array.prototype.slice.call(
      deck.querySelectorAll("[data-deck-card]")
    );
    if (cards.length < 2) return;

    var reducedMotion =
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    var order = cards.slice();
    var paused = false;
    var inView = true;
    var stepping = false;
    var timer = null;

    function syncSlots() {
      order.forEach(function (card, idx) {
        card.setAttribute("data-slot", String(idx));
        card.removeAttribute("data-leaving");
      });
    }

    function advance() {
      if (stepping) return;
      var front = order[0];
      if (reducedMotion) {
        order.push(order.shift());
        syncSlots();
        return;
      }
      stepping = true;
      front.setAttribute("data-leaving", "true");
      window.setTimeout(function () {
        order.push(order.shift());
        syncSlots();
        stepping = false;
      }, 280);
    }

    function startTimer() {
      if (reducedMotion || timer !== null || paused || !inView || document.hidden) {
        return;
      }
      timer = window.setInterval(advance, 2800);
    }

    function stopTimer() {
      if (timer !== null) {
        window.clearInterval(timer);
        timer = null;
      }
    }

    cards.forEach(function (card) {
      card.addEventListener("click", function () {
        stopTimer();
        advance();
        startTimer();
      });
    });

    deck.addEventListener("mouseenter", function () {
      paused = true;
      stopTimer();
    });

    deck.addEventListener("mouseleave", function () {
      paused = false;
      startTimer();
    });

    deck.addEventListener("focusin", function () {
      paused = true;
      stopTimer();
    });

    deck.addEventListener("focusout", function () {
      paused = false;
      startTimer();
    });

    document.addEventListener("visibilitychange", function () {
      if (document.hidden) {
        stopTimer();
      } else {
        startTimer();
      }
    });

    if ("IntersectionObserver" in window) {
      var obs = new IntersectionObserver(function (entries) {
        entries.forEach(function (entry) {
          inView = entry.isIntersecting;
          if (inView) {
            startTimer();
          } else {
            stopTimer();
          }
        });
      });
      obs.observe(deck);
    }

    syncSlots();
    startTimer();
  }

  initScrollHeader();
  initMobileMenu();
  initWorkflowDeck();
  initTablists();
  initCopyButtons();
  initDocsFilter();
})();
