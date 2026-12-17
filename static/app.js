/* Shared UI behaviour for every page. Loaded from base.html (CSP: script-src 'self'). */
(function () {
    "use strict";

    function toggleTheme() {
        var isDark = document.documentElement.getAttribute("data-theme") === "dark";
        var theme = isDark ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", theme);
        localStorage.setItem("theme", theme);
        updateBtn();
    }

    function updateBtn() {
        var btn = document.getElementById("theme-btn");
        if (btn) btn.textContent = document.documentElement.getAttribute("data-theme") === "dark" ? "Light" : "Dark";
    }

    if (localStorage.getItem("theme") === "dark") {
        document.documentElement.setAttribute("data-theme", "dark");
    }
    updateBtn();

    var themeBtn = document.getElementById("theme-btn");
    if (themeBtn) themeBtn.addEventListener("click", toggleTheme);

    // auto-dismiss flash messages
    document.querySelectorAll(".flash-msg").forEach(function (el) {
        setTimeout(function () { if (el.parentElement) el.remove(); }, 5000);
    });

    document.addEventListener("click", function (e) {
        var close = e.target.closest("[data-flash-close]");
        if (close && close.parentElement) close.parentElement.remove();

        // rename form toggle on project cards
        var toggle = e.target.closest("[data-rename-toggle]");
        if (toggle) {
            var id = toggle.getAttribute("data-rename-toggle");
            var form = document.getElementById("rename-form-" + id);
            var btn = document.getElementById("rename-btn-" + id);
            if (!form) return;
            if (toggle.hasAttribute("data-rename-cancel")) {
                form.style.display = "none";
                if (btn) btn.style.display = "";
            } else {
                form.style.display = "flex";
                toggle.style.display = "none";
                var input = form.querySelector("input[name=name]");
                if (input) input.focus();
            }
        }

        var sel = e.target.closest("[data-select-on-click]");
        if (sel && typeof sel.select === "function") sel.select();
    });

    // confirmation dialogs (were inline onsubmit handlers)
    document.addEventListener("submit", function (e) {
        var form = e.target;
        if (form && form.hasAttribute && form.hasAttribute("data-confirm")) {
            if (!confirm(form.getAttribute("data-confirm"))) e.preventDefault();
        }
    });
})();
