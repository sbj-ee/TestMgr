/* Project page: expand/collapse, bulk actions, section filter and drag-to-reorder.
   Plain JavaScript, served from /static (CSP script-src 'self'). */
(function () {
    "use strict";

    function toggleTest(id) {
        var body = document.getElementById("test-body-" + id);
        var btn = document.getElementById("toggle-" + id);
        if (!body) return;
        if (body.classList.contains("collapsed")) {
            body.classList.remove("collapsed");
            if (btn) btn.textContent = "Hide";
            sessionStorage.setItem("test-" + id, "open");
        } else {
            body.classList.add("collapsed");
            if (btn) btn.textContent = "Show";
            sessionStorage.removeItem("test-" + id);
        }
    }

    function toggleAll(expand) {
        document.querySelectorAll(".test-body").forEach(function (el) {
            var id = el.id.replace("test-body-", "");
            var btn = document.getElementById("toggle-" + id);
            if (expand) {
                el.classList.remove("collapsed");
                if (btn) btn.textContent = "Hide";
                sessionStorage.setItem("test-" + id, "open");
            } else {
                el.classList.add("collapsed");
                if (btn) btn.textContent = "Show";
                sessionStorage.removeItem("test-" + id);
            }
        });
    }

    function updateBulkBar() {
        var checks = document.querySelectorAll(".test-check:checked");
        var bar = document.getElementById("bulk-bar");
        var countEl = document.getElementById("bulk-count");
        var selectAll = document.getElementById("select-all");
        var allChecks = document.querySelectorAll(".test-check");
        if (!bar) return;
        if (checks.length > 0) {
            bar.style.display = "flex";
            countEl.textContent = checks.length + " test(s) selected";
        } else {
            bar.style.display = "none";
        }
        if (selectAll) selectAll.checked = allChecks.length > 0 && checks.length === allChecks.length;
    }

    function selectedIds() {
        return Array.from(document.querySelectorAll(".test-check:checked")).map(function (cb) { return cb.value; }).join(",");
    }

    function submitBulk(action) {
        var checks = document.querySelectorAll(".test-check:checked");
        if (checks.length === 0) return;
        if (action === "delete" && !confirm("Delete " + checks.length + " selected test(s)?")) return;
        document.getElementById("bulk-test-ids").value = selectedIds();
        document.getElementById("bulk-action-field").value = action;
        document.getElementById("bulk-form").submit();
    }

    function submitBulkAssign(val) {
        var checks = document.querySelectorAll(".test-check:checked");
        var select = document.getElementById("bulk-assign-select");
        if (checks.length === 0) { if (select) select.value = ""; return; }
        document.getElementById("bulk-test-ids").value = selectedIds();
        document.getElementById("bulk-action-field").value = "assign";
        document.getElementById("bulk-assign-to").value = val === "__unassign__" ? "" : val;
        document.getElementById("bulk-form").submit();
    }

    document.querySelectorAll(".test-body").forEach(function (el) {
        var id = el.id.replace("test-body-", "");
        if (sessionStorage.getItem("test-" + id) === "open") {
            el.classList.remove("collapsed");
            var btn = document.getElementById("toggle-" + id);
            if (btn) btn.textContent = "Hide";
        }
    });

    document.addEventListener("click", function (e) {
        var t = e.target.closest("[data-toggle-test]");
        if (t) { toggleTest(t.getAttribute("data-toggle-test")); return; }
        var all = e.target.closest("[data-toggle-all]");
        if (all) { toggleAll(all.getAttribute("data-toggle-all") === "expand"); return; }
        var bulk = e.target.closest("[data-bulk]");
        if (bulk) { submitBulk(bulk.getAttribute("data-bulk")); }
    });

    document.addEventListener("change", function (e) {
        if (e.target.id === "select-all") {
            var checked = e.target.checked;
            document.querySelectorAll(".test-check").forEach(function (cb) { cb.checked = checked; });
            updateBulkBar();
        } else if (e.target.classList.contains("test-check")) {
            updateBulkBar();
        } else if (e.target.hasAttribute("data-bulk-assign")) {
            if (e.target.value !== "") submitBulkAssign(e.target.value);
        } else if (e.target.hasAttribute("data-auto-submit")) {
            e.target.form.submit();
        }
    });

    // if a duplicate-title warning is shown for an edit, open that test
    var warning = document.getElementById("duplicate-warning");
    if (warning) {
        var card = warning.closest(".test-card");
        if (card) {
            var body = card.querySelector(".test-body");
            if (body) body.classList.remove("collapsed");
        }
        warning.scrollIntoView({ block: "center" });
    }

    // ---- drag to reorder (HTML5 drag and drop, within the same section group) ----
    var list = document.getElementById("test-list");
    if (!list) return;
    var dragged = null;

    function groupOf(card) { return card.closest(".section-group"); }

    list.addEventListener("dragstart", function (e) {
        var handle = e.target.closest(".drag-handle");
        if (!handle) { e.preventDefault(); return; }
        dragged = handle.closest(".test-card");
        dragged.classList.add("dragging");
        e.dataTransfer.effectAllowed = "move";
        try { e.dataTransfer.setData("text/plain", dragged.getAttribute("data-test-id")); } catch (err) { /* IE */ }
    });

    list.addEventListener("dragover", function (e) {
        if (!dragged) return;
        var target = e.target.closest(".test-card");
        if (!target || target === dragged || groupOf(target) !== groupOf(dragged)) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = "move";
        var rect = target.getBoundingClientRect();
        var before = (e.clientY - rect.top) < rect.height / 2;
        groupOf(target).insertBefore(dragged, before ? target : target.nextSibling);
    });

    list.addEventListener("drop", function (e) {
        if (dragged) e.preventDefault();
    });

    list.addEventListener("dragend", function () {
        if (!dragged) return;
        dragged.classList.remove("dragging");
        dragged = null;
        saveOrder();
    });

    function saveOrder() {
        var ids = Array.from(list.querySelectorAll(".test-card")).map(function (c) { return c.getAttribute("data-test-id"); });
        var body = new URLSearchParams();
        body.set("order", ids.join(","));
        body.set("csrf_token", list.getAttribute("data-csrf"));
        fetch(list.getAttribute("data-reorder-url"), {
            method: "POST",
            body: body,
            credentials: "same-origin",
            headers: { "X-Requested-With": "fetch" }
        }).then(function (resp) {
            if (!resp.ok) { alert("Could not save the new order. Reload the page and try again."); return; }
            showSaved();
        }).catch(function () {
            alert("Could not save the new order. Reload the page and try again.");
        });
    }

    function showSaved() {
        var note = document.getElementById("reorder-status");
        if (!note) return;
        note.textContent = "Order saved.";
        setTimeout(function () { note.textContent = ""; }, 3000);
    }
})();
