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

  function initDownloadMenus() {
    var base = "https://github.com/CodeFXR/Crolendar/releases/download/v0.2.0/";
    var menus = document.querySelectorAll("[data-download-menu]");
    menus.forEach(function (menu) {
      var trigger = menu.querySelector("[data-download-trigger]");
      var popover = menu.querySelector("[data-download-popover]");
      if (!trigger || !popover) return;

      var archButtons = Array.prototype.slice.call(
        popover.querySelectorAll("[data-arch]")
      );
      var links = Array.prototype.slice.call(
        popover.querySelectorAll("a[data-asset-template]")
      );

      function setArch(arch) {
        archButtons.forEach(function (btn) {
          btn.setAttribute("aria-pressed", String(btn.getAttribute("data-arch") === arch));
        });
        links.forEach(function (a) {
          var tpl = a.getAttribute("data-asset-template");
          var file = tpl.replace("{arch}", arch);
          a.setAttribute("href", base + file);
          a.setAttribute("download", file);
        });
      }

      function setOpen(open, restoreFocus) {
        trigger.setAttribute("aria-expanded", String(open));
        popover.hidden = !open;
        if (open) {
          if (links.length) links[0].focus();
        } else if (restoreFocus) {
          trigger.focus();
        }
      }

      setArch("amd64");

      trigger.addEventListener("click", function () {
        var isOpen = trigger.getAttribute("aria-expanded") === "true";
        setOpen(!isOpen, false);
      });

      trigger.addEventListener("keydown", function (event) {
        if (event.key === "ArrowDown") {
          event.preventDefault();
          setOpen(true, false);
        }
      });

      archButtons.forEach(function (btn) {
        btn.addEventListener("click", function () {
          setArch(btn.getAttribute("data-arch"));
        });
      });

      popover.addEventListener("keydown", function (event) {
        if (event.key === "Escape") {
          event.preventDefault();
          setOpen(false, true);
          return;
        }
        var idx = links.indexOf(document.activeElement);
        if (idx === -1) return;
        if (event.key === "ArrowDown") {
          event.preventDefault();
          links[(idx + 1) % links.length].focus();
        } else if (event.key === "ArrowUp") {
          event.preventDefault();
          links[(idx - 1 + links.length) % links.length].focus();
        } else if (event.key === "Home") {
          event.preventDefault();
          links[0].focus();
        } else if (event.key === "End") {
          event.preventDefault();
          links[links.length - 1].focus();
        }
      });

      document.addEventListener("click", function (event) {
        if (popover.hidden) return;
        if (!menu.contains(event.target)) {
          setOpen(false, false);
        }
      });
    });
  }

  function initConstellation() {
    var canvas = document.querySelector("[data-constellation]");
    if (!canvas) return;
    var ctx = canvas.getContext("2d");
    if (!ctx) return;

    var host = canvas.parentElement;
    if (!host) return;

    var styles = window.getComputedStyle(document.documentElement);
    var dotRGB = styles.getPropertyValue("--constellation-rgb").trim();
    var hoverRGB = styles.getPropertyValue("--constellation-hover-rgb").trim();
    if (!dotRGB) return;

    var reducedMotion =
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    var width = 0;
    var height = 0;
    var dpr = 1;
    var nodes = [];
    var pointer = { x: -9999, y: -9999, radius: 150 };
    var maxDist = 140;
    var rafId = null;
    var inView = true;

    function seedNodes() {
      var area = width * height;
      var count = Math.max(24, Math.min(Math.floor(area / 9500), 75));
      nodes = [];
      for (var i = 0; i < count; i++) {
        nodes.push({
          x: Math.random() * width,
          y: Math.random() * height,
          vx: (Math.random() - 0.5) * 0.55,
          vy: (Math.random() - 0.5) * 0.55,
          r: Math.random() * 1.6 + 1.4,
          alpha: Math.random() * 0.35 + 0.45
        });
      }
    }

    function resize() {
      var rect = host.getBoundingClientRect();
      width = Math.max(1, Math.floor(rect.width));
      height = Math.max(1, Math.floor(rect.height));
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      seedNodes();
      drawFrame(false);
    }

    function drawFrame(advance) {
      ctx.clearRect(0, 0, width, height);

      for (var i = 0; i < nodes.length; i++) {
        var a = nodes[i];
        for (var j = i + 1; j < nodes.length; j++) {
          var b = nodes[j];
          var dx = a.x - b.x;
          var dy = a.y - b.y;
          var dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < maxDist) {
            var lineAlpha = 0.42 * (1 - dist / maxDist);
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.strokeStyle = "rgba(" + dotRGB + ", " + lineAlpha.toFixed(3) + ")";
            ctx.lineWidth = 1.1;
            ctx.stroke();
          }
        }

        if (hoverRGB) {
          var pdx = a.x - pointer.x;
          var pdy = a.y - pointer.y;
          var pdist = Math.sqrt(pdx * pdx + pdy * pdy);
          if (pdist > 1 && pdist < pointer.radius) {
            var pAlpha = 0.65 * (1 - pdist / pointer.radius);
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(pointer.x, pointer.y);
            ctx.strokeStyle = "rgba(" + hoverRGB + ", " + pAlpha.toFixed(3) + ")";
            ctx.lineWidth = 1.4;
            ctx.stroke();
            if (advance) {
              var push = (pointer.radius - pdist) / pointer.radius;
              a.x += (pdx / pdist) * push * 1.1;
              a.y += (pdy / pdist) * push * 1.1;
            }
          }
        }
      }

      for (var k = 0; k < nodes.length; k++) {
        var n = nodes[k];
        if (advance) {
          n.x += n.vx;
          n.y += n.vy;
          if (n.x < 10 || n.x > width - 10) {
            n.vx *= -1;
            n.x = Math.max(10, Math.min(width - 10, n.x));
          }
          if (n.y < 10 || n.y > height - 10) {
            n.vy *= -1;
            n.y = Math.max(10, Math.min(height - 10, n.y));
          }
        }
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = "rgba(" + dotRGB + ", " + n.alpha.toFixed(3) + ")";
        ctx.fill();
      }
    }

    function loop() {
      if (!inView || document.hidden) {
        rafId = null;
        return;
      }
      drawFrame(true);
      rafId = window.requestAnimationFrame(loop);
    }

    function start() {
      if (reducedMotion || rafId !== null || !inView || document.hidden) return;
      rafId = window.requestAnimationFrame(loop);
    }

    host.addEventListener("mousemove", function (event) {
      var rect = host.getBoundingClientRect();
      pointer.x = event.clientX - rect.left;
      pointer.y = event.clientY - rect.top;
    });

    host.addEventListener("mouseleave", function () {
      pointer.x = -9999;
      pointer.y = -9999;
    });

    window.addEventListener("resize", resize);
    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) start();
    });

    if ("IntersectionObserver" in window) {
      var obs = new IntersectionObserver(function (entries) {
        entries.forEach(function (entry) {
          inView = entry.isIntersecting;
          if (inView) start();
        });
      });
      obs.observe(host);
    }

    resize();
    start();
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
  initConstellation();
  initWorkflowDeck();
  initTablists();
  initCopyButtons();
  initDocsFilter();
  initDownloadMenus();
})();
