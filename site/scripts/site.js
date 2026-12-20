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
    var inertedSiblings = [];

    function getFocusable() {
      return Array.prototype.slice.call(
        overlay.querySelectorAll(
          'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])'
        )
      );
    }

    function setBackgroundInert(makeInert) {
      if (makeInert) {
        inertedSiblings = [];
        Array.prototype.slice.call(document.body.children).forEach(function (child) {
          if (child === overlay || child.tagName === "SCRIPT") return;
          if (!child.hasAttribute("inert")) {
            child.setAttribute("inert", "");
            inertedSiblings.push(child);
          }
        });
      } else {
        inertedSiblings.forEach(function (el) {
          el.removeAttribute("inert");
        });
        inertedSiblings = [];
      }
    }

    function setOpen(open, restoreFocus) {
      toggle.setAttribute("aria-expanded", String(open));
      toggle.setAttribute(
        "aria-label",
        open ? "Close navigation menu" : "Open navigation menu"
      );
      overlay.setAttribute("data-open", open ? "true" : "false");
      if (open) {
        overlay.removeAttribute("inert");
        setBackgroundInert(true);
      } else {
        overlay.setAttribute("inert", "");
        setBackgroundInert(false);
      }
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
      if (overlay.getAttribute("data-open") !== "true") return;
      if (event.key === "Escape") {
        event.preventDefault();
        setOpen(false, true);
        return;
      }
      if (event.key === "Tab") {
        var focusables = getFocusable();
        if (!focusables.length) return;
        var first = focusables[0];
        var last = focusables[focusables.length - 1];
        if (event.shiftKey) {
          if (document.activeElement === first || !overlay.contains(document.activeElement)) {
            event.preventDefault();
            last.focus();
          }
        } else if (document.activeElement === last || !overlay.contains(document.activeElement)) {
          event.preventDefault();
          first.focus();
        }
      }
    });

    // W-01: Close the mobile drawer and restore background interactivity if the
    // viewport widens across the desktop breakpoint while the drawer is open.
    if (typeof window.matchMedia === "function") {
      var desktopMQ = window.matchMedia("(min-width: 48rem)");
      var closeOnDesktop = function (e) {
        if (e.matches && overlay.getAttribute("data-open") === "true") {
          setOpen(false, false);
        }
      };
      if (typeof desktopMQ.addEventListener === "function") {
        desktopMQ.addEventListener("change", closeOnDesktop);
      } else if (typeof desktopMQ.addListener === "function") {
        desktopMQ.addListener(closeOnDesktop);
      }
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

    function fallbackCopyText(text) {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.className = "sr-only";
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try {
        ok = document.execCommand("copy");
      } catch (e) {
        ok = false;
      }
      document.body.removeChild(ta);
      return ok;
    }

    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var targetId = btn.getAttribute("data-copy-target");
        var source = targetId ? document.getElementById(targetId) : null;
        if (!source) return;
        var text = source.textContent.trim();
        var original = btn.getAttribute("data-copy-label") || "Copy";

        function markCopied() {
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

        function markFailed() {
          btn.textContent = "Copy failed";
          if (live) {
            live.textContent = "Copy failed. Select and copy the command manually.";
          }
          window.setTimeout(function () {
            btn.textContent = original;
          }, 1800);
        }

        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(markCopied).catch(function () {
            if (fallbackCopyText(text)) {
              markCopied();
            } else {
              markFailed();
            }
          });
        } else if (fallbackCopyText(text)) {
          markCopied();
        } else {
          markFailed();
        }
      });
    });
  }

  function initDocsHub() {
    var content = document.querySelector("[data-docs-content]");
    var sections = Array.prototype.slice.call(
      document.querySelectorAll("[data-doc-section]")
    );
    if (!content || !sections.length) return;

    var input = document.getElementById("docs-filter");
    var empty = document.getElementById("docs-empty");
    var resetBtn = document.getElementById("docs-filter-reset");
    var status = document.getElementById("docs-filter-status");
    var navItems = Array.prototype.slice.call(
      document.querySelectorAll("[data-nav-section]")
    );
    var pager = document.getElementById("docs-pager");
    var prevBtn = document.getElementById("docs-prev");
    var nextBtn = document.getElementById("docs-next");

    var sectionIds = sections.map(function (sec) {
      return sec.id;
    });
    var sectionTitles = {};
    navItems.forEach(function (item) {
      var id = item.getAttribute("data-nav-section");
      var label = item.querySelector(".docs-nav-title span");
      if (id && label) {
        sectionTitles[id] = label.textContent.trim();
      }
    });

    var activeId = sectionIds[0];

    function resolveSectionForHash(rawHash) {
      var targetId = (rawHash || "").replace(/^#/, "");
      if (!targetId) return { sectionId: sectionIds[0], subId: null };
      if (sectionIds.indexOf(targetId) !== -1) {
        return { sectionId: targetId, subId: null };
      }
      var el = document.getElementById(targetId);
      if (el) {
        var parentSec = el.closest("[data-doc-section]");
        if (parentSec && parentSec.id) {
          return { sectionId: parentSec.id, subId: targetId };
        }
      }
      return { sectionId: sectionIds[0], subId: null };
    }

    function renderPager(inSearch) {
      if (!pager || !prevBtn || !nextBtn) return;
      if (inSearch) {
        pager.hidden = true;
        return;
      }
      var idx = sectionIds.indexOf(activeId);
      pager.hidden = false;
      if (idx > 0) {
        var prevId = sectionIds[idx - 1];
        prevBtn.hidden = false;
        prevBtn.setAttribute("data-target-section", prevId);
        prevBtn.textContent = "Previous: " + (sectionTitles[prevId] || prevId);
      } else {
        prevBtn.hidden = true;
      }
      if (idx >= 0 && idx < sectionIds.length - 1) {
        var nextId = sectionIds[idx + 1];
        nextBtn.hidden = false;
        nextBtn.setAttribute("data-target-section", nextId);
        nextBtn.textContent = "Next: " + (sectionTitles[nextId] || nextId);
      } else {
        nextBtn.hidden = true;
      }
    }

    function showSection(sectionId, options) {
      var opts = options || {};
      if (sectionIds.indexOf(sectionId) === -1) {
        sectionId = sectionIds[0];
      }
      activeId = sectionId;
      content.setAttribute("data-search-mode", "false");

      sections.forEach(function (sec) {
        sec.hidden = sec.id !== activeId;
      });

      navItems.forEach(function (item) {
        var id = item.getAttribute("data-nav-section");
        var isCurrent = id === activeId;
        item.hidden = false;
        item.setAttribute("data-expanded", isCurrent ? "true" : "false");
        var link = item.querySelector("[data-doc-link]");
        if (link) {
          if (isCurrent) {
            link.setAttribute("aria-current", "page");
          } else {
            link.removeAttribute("aria-current");
          }
        }
      });

      if (empty) empty.hidden = true;
      if (status) status.textContent = "";
      renderPager(false);

      if (opts.updateHash) {
        var targetHash = "#" + (opts.subId || activeId);
        if (window.history && window.history.replaceState) {
          window.history.replaceState(null, "", targetHash);
        } else {
          window.location.hash = targetHash;
        }
      }

      var reducedMotion =
        window.matchMedia &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      var scrollBehavior = reducedMotion ? "auto" : "smooth";

      if (opts.subId) {
        var subEl = document.getElementById(opts.subId);
        if (subEl && subEl.scrollIntoView) {
          subEl.scrollIntoView({ behavior: scrollBehavior, block: "start" });
        }
      } else if (opts.scrollToTop) {
        var topY = content.getBoundingClientRect().top + window.scrollY - 84;
        window.scrollTo({ top: Math.max(0, topY), behavior: scrollBehavior });
      }
    }

    function applyFilter() {
      var query = input ? input.value.trim().toLowerCase() : "";
      if (!query) {
        showSection(activeId, { updateHash: false, scrollToTop: false });
        return;
      }

      content.setAttribute("data-search-mode", "true");
      var visibleCount = 0;
      sections.forEach(function (sec) {
        var hay = (sec.getAttribute("data-keywords") || "") + " " + sec.textContent;
        var match = hay.toLowerCase().indexOf(query) !== -1;
        sec.hidden = !match;
        if (match) visibleCount += 1;

        var navItem = document.querySelector('[data-nav-section="' + sec.id + '"]');
        if (navItem) {
          navItem.hidden = !match;
          navItem.setAttribute("data-expanded", match ? "true" : "false");
        }
      });

      if (empty) empty.hidden = visibleCount > 0;
      renderPager(true);
      if (status) {
        status.textContent = visibleCount + " of " + sections.length + " sections match.";
      }
    }

    navItems.forEach(function (item) {
      var titleLink = item.querySelector("[data-doc-link]");
      if (titleLink) {
        titleLink.addEventListener("click", function (event) {
          event.preventDefault();
          var targetId = titleLink.getAttribute("data-doc-link");
          if (input && input.value) {
            input.value = "";
          }
          showSection(targetId, { updateHash: true, scrollToTop: true });
        });
      }

      var subLinks = Array.prototype.slice.call(
        item.querySelectorAll("[data-doc-sublink]")
      );
      subLinks.forEach(function (subLink) {
        subLink.addEventListener("click", function (event) {
          event.preventDefault();
          var parentId = subLink.getAttribute("data-doc-sublink");
          var subId = (subLink.getAttribute("href") || "").replace(/^#/, "");
          if (input && input.value) {
            input.value = "";
          }
          showSection(parentId, { updateHash: true, subId: subId });
        });
      });
    });

    if (prevBtn) {
      prevBtn.addEventListener("click", function () {
        var targetId = prevBtn.getAttribute("data-target-section");
        if (targetId) showSection(targetId, { updateHash: true, scrollToTop: true });
      });
    }

    if (nextBtn) {
      nextBtn.addEventListener("click", function () {
        var targetId = nextBtn.getAttribute("data-target-section");
        if (targetId) showSection(targetId, { updateHash: true, scrollToTop: true });
      });
    }

    if (input) {
      input.addEventListener("input", applyFilter);
    }

    if (resetBtn && input) {
      resetBtn.addEventListener("click", function () {
        input.value = "";
        showSection(activeId, { updateHash: false, scrollToTop: false });
        input.focus();
      });
    }

    window.addEventListener("hashchange", function () {
      var resolved = resolveSectionForHash(window.location.hash);
      if (input && input.value) input.value = "";
      showSection(resolved.sectionId, {
        updateHash: false,
        subId: resolved.subId,
        scrollToTop: !resolved.subId
      });
    });

    var initial = resolveSectionForHash(window.location.hash);
    showSection(initial.sectionId, {
      updateHash: false,
      subId: initial.subId,
      scrollToTop: false
    });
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
  initDocsHub();
})();
