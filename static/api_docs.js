/* Interactive API docs for /api/docs. No external dependencies; all content is
   inserted with textContent, never as HTML. */
(function () {
    "use strict";

    var METHODS = ["get", "post", "put", "patch", "delete"];
    var body = document.body;
    var specUrl = body.getAttribute("data-spec-url");
    var csrf = (document.querySelector('meta[name="csrf-token"]') || {}).content || "";
    var tokenInput = document.getElementById("token");
    var opsRoot = document.getElementById("ops");
    var specInfo = document.getElementById("spec-info");
    var spec = null;

    document.getElementById("clear-token").addEventListener("click", function () {
        tokenInput.value = "";
        tokenInput.focus();
    });

    function el(tag, cls, text) {
        var e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text !== undefined && text !== null) e.textContent = String(text);
        return e;
    }

    function resolve(schema) {
        var seen = 0;
        while (schema && schema.$ref && seen++ < 20) {
            var parts = schema.$ref.replace(/^#\//, "").split("/");
            var target = spec;
            for (var i = 0; i < parts.length; i++) {
                target = target ? target[parts[i].replace(/~1/g, "/").replace(/~0/g, "~")] : undefined;
            }
            schema = target;
        }
        return schema || {};
    }

    function refName(schema) {
        return schema && schema.$ref ? schema.$ref.split("/").pop() : "";
    }

    function typeName(schema) {
        if (!schema) return "";
        if (schema.$ref) return refName(schema);
        var t = schema.type;
        if (Array.isArray(t)) t = t.join(" | ");
        if (t === "array") return "array of " + typeName(schema.items);
        return t || "object";
    }

    function sample(schema, depth) {
        schema = schema || {};
        depth = depth || 0;
        if (depth > 6) return null;
        if (schema.example !== undefined) return schema.example;
        var s = resolve(schema);
        if (s.example !== undefined) return s.example;
        if (s.enum) return s.enum[0];
        var t = s.type;
        if (Array.isArray(t)) t = t.filter(function (x) { return x !== "null"; })[0];
        if (t === "object" || s.properties) {
            var o = {};
            var props = s.properties || {};
            Object.keys(props).forEach(function (k) { o[k] = sample(props[k], depth + 1); });
            return o;
        }
        if (t === "array") return [sample(s.items, depth + 1)];
        if (t === "integer" || t === "number") return s.minimum !== undefined ? s.minimum : 0;
        if (t === "boolean") return true;
        if (t === "null") return null;
        return "string";
    }

    function schemaTable(schema) {
        var s = resolve(schema);
        var wrap = el("div");
        var name = refName(schema);
        if (name) wrap.appendChild(el("div", "muted", "Schema: " + name));
        if (!s.properties) {
            wrap.appendChild(el("div", "muted", typeName(schema)));
            return wrap;
        }
        var table = el("table");
        var hr = el("tr");
        ["Field", "Type", "Required", "Description"].forEach(function (h) { hr.appendChild(el("th", null, h)); });
        table.appendChild(hr);
        var req = s.required || [];
        Object.keys(s.properties).forEach(function (k) {
            var p = s.properties[k];
            var pr = resolve(p);
            var tr = el("tr");
            tr.appendChild(el("td", null, k));
            var t = typeName(p);
            if (pr.enum) t += " (" + pr.enum.join(", ") + ")";
            tr.appendChild(el("td", null, t));
            tr.appendChild(el("td", null, req.indexOf(k) >= 0 ? "yes" : ""));
            tr.appendChild(el("td", null, p.description || pr.description || ""));
            table.appendChild(tr);
        });
        wrap.appendChild(table);
        return wrap;
    }

    function paramsOf(pathItem, op) {
        return (pathItem.parameters || []).concat(op.parameters || []);
    }

    function renderParams(params) {
        var table = el("table");
        var hr = el("tr");
        ["Name", "In", "Type", "Required", "Description"].forEach(function (h) { hr.appendChild(el("th", null, h)); });
        table.appendChild(hr);
        params.forEach(function (p) {
            var tr = el("tr");
            var sc = p.schema || {};
            var t = typeName(sc);
            if (sc.enum) t += " (" + sc.enum.join(", ") + ")";
            if (sc.default !== undefined) t += ", default " + JSON.stringify(sc.default);
            tr.appendChild(el("td", null, p.name));
            tr.appendChild(el("td", null, p.in));
            tr.appendChild(el("td", null, t));
            tr.appendChild(el("td", null, p.required ? "yes" : ""));
            tr.appendChild(el("td", null, p.description || ""));
            table.appendChild(tr);
        });
        return table;
    }

    function renderResponses(op) {
        var table = el("table");
        var hr = el("tr");
        ["Status", "Description", "Body"].forEach(function (h) { hr.appendChild(el("th", null, h)); });
        table.appendChild(hr);
        Object.keys(op.responses || {}).forEach(function (code) {
            var r = op.responses[code];
            var tr = el("tr");
            tr.appendChild(el("td", null, code));
            tr.appendChild(el("td", null, r.description || ""));
            var content = r.content || {};
            var mt = Object.keys(content)[0];
            tr.appendChild(el("td", null, mt ? mt + (refName(content[mt].schema) ? " (" + refName(content[mt].schema) + ")" : "") : ""));
            table.appendChild(tr);
        });
        return table;
    }

    function buildUrl(path, inputs) {
        var url = path;
        var query = [];
        inputs.forEach(function (item) {
            var v = item.input.value;
            if (item.param.in === "path") {
                url = url.replace("{" + item.param.name + "}", encodeURIComponent(v));
            } else if (item.param.in === "query" && v !== "") {
                query.push(encodeURIComponent(item.param.name) + "=" + encodeURIComponent(v));
            }
        });
        return url + (query.length ? "?" + query.join("&") : "");
    }

    function renderTry(path, method, pathItem, op) {
        var box = el("div", "try");
        box.appendChild(el("h3", null, "Try it"));
        var grid = el("div", "grid");
        var inputs = [];
        paramsOf(pathItem, op).forEach(function (p) {
            var id = "p-" + method + "-" + path.replace(/\W/g, "_") + "-" + p.name;
            var label = el("label", null, p.name + " (" + p.in + (p.required ? ", required" : "") + ")");
            label.htmlFor = id;
            var input = el("input");
            input.type = "text";
            input.id = id;
            var sc = p.schema || {};
            if (sc.default !== undefined && p.in === "query") input.placeholder = "default " + sc.default;
            grid.appendChild(label);
            grid.appendChild(input);
            inputs.push({ param: p, input: input });
        });
        box.appendChild(grid);

        var bodyArea = null;
        var reqSchema = op.requestBody && op.requestBody.content && op.requestBody.content["application/json"];
        if (reqSchema) {
            box.appendChild(el("label", null, "JSON body"));
            bodyArea = el("textarea");
            bodyArea.rows = 6;
            bodyArea.spellcheck = false;
            bodyArea.value = JSON.stringify(sample(reqSchema.schema), null, 2);
            box.appendChild(bodyArea);
        }
        var send = el("button", null, "Send request");
        send.type = "button";
        box.appendChild(send);
        var status = el("div", "result-status");
        var out = el("pre");
        out.hidden = true;
        box.appendChild(status);
        box.appendChild(out);

        send.addEventListener("click", function () {
            var url = buildUrl(path, inputs);
            var headers = { "Accept": "application/json" };
            var opts = { method: method.toUpperCase(), headers: headers, credentials: "same-origin" };
            var token = tokenInput.value.trim();
            if (token) {
                headers["Authorization"] = "Bearer " + token;
            } else if (["POST", "PUT", "PATCH", "DELETE"].indexOf(opts.method) >= 0 && csrf) {
                headers["X-CSRF-Token"] = csrf;
            }
            if (bodyArea) {
                headers["Content-Type"] = "application/json";
                opts.body = bodyArea.value;
            }
            status.textContent = opts.method + " " + url + " \u2026";
            status.className = "result-status";
            send.disabled = true;
            fetch(url, opts).then(function (resp) {
                return resp.text().then(function (text) {
                    status.textContent = opts.method + " " + url + " \u2192 " + resp.status + " " + resp.statusText;
                    var shown = text;
                    try { shown = JSON.stringify(JSON.parse(text), null, 2); } catch (e) { /* not JSON */ }
                    out.textContent = shown || "(empty body)";
                    out.hidden = false;
                });
            }).catch(function (err) {
                status.textContent = "Request failed: " + err;
                status.className = "result-status err";
            }).then(function () { send.disabled = false; });
        });
        return box;
    }

    function renderOp(path, method, pathItem, op) {
        var d = el("details", "op");
        var sum = el("summary");
        sum.appendChild(el("span", "method m-" + method, method.toUpperCase()));
        sum.appendChild(el("code", "path", path));
        sum.appendChild(el("span", null, op.summary || ""));
        var sec = op.security !== undefined ? op.security : spec.security;
        if (!sec || !sec.length) sum.appendChild(el("span", "badge", "no auth"));
        d.appendChild(sum);
        var b = el("div", "body-op");
        if (op.description) b.appendChild(el("p", null, op.description));
        var params = paramsOf(pathItem, op);
        if (params.length) {
            b.appendChild(el("h3", null, "Parameters"));
            b.appendChild(renderParams(params));
        }
        var reqSchema = op.requestBody && op.requestBody.content && op.requestBody.content["application/json"];
        if (reqSchema) {
            b.appendChild(el("h3", null, "Request body" + (op.requestBody.required ? " (required)" : "")));
            b.appendChild(schemaTable(reqSchema.schema));
            b.appendChild(el("h3", null, "Example"));
            b.appendChild(el("pre", null, JSON.stringify(sample(reqSchema.schema), null, 2)));
        }
        b.appendChild(el("h3", null, "Responses"));
        b.appendChild(renderResponses(op));
        if (path !== "/api/docs") b.appendChild(renderTry(path, method, pathItem, op));
        d.appendChild(b);
        return d;
    }

    function render() {
        opsRoot.textContent = "";
        if (spec.info && spec.info.description) opsRoot.appendChild(el("p", null, spec.info.description));
        var tags = (spec.tags || []).map(function (t) { return t.name; });
        var byTag = {};
        Object.keys(spec.paths || {}).forEach(function (path) {
            var item = spec.paths[path];
            METHODS.forEach(function (m) {
                if (!item[m]) return;
                var tag = (item[m].tags && item[m].tags[0]) || "Other";
                if (tags.indexOf(tag) < 0) tags.push(tag);
                (byTag[tag] = byTag[tag] || []).push([path, m, item, item[m]]);
            });
        });
        tags.forEach(function (tag) {
            if (!byTag[tag]) return;
            opsRoot.appendChild(el("h2", "tag", tag));
            byTag[tag].forEach(function (x) { opsRoot.appendChild(renderOp(x[0], x[1], x[2], x[3])); });
        });
    }

    fetch(specUrl, { credentials: "same-origin" }).then(function (r) {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
    }).then(function (s) {
        spec = s;
        specInfo.textContent = "";
        specInfo.appendChild(document.createTextNode("Version " + (s.info.version || "") + " \u00b7 OpenAPI " + s.openapi + " \u00b7 "));
        var a = el("a", null, "openapi.json");
        a.href = specUrl;
        specInfo.appendChild(a);
        render();
    }).catch(function (err) {
        opsRoot.textContent = "";
        opsRoot.appendChild(el("p", "err", "Could not load the OpenAPI document: " + err));
    });
})();
