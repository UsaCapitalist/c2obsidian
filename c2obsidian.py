#!/usr/bin/env python3
l_msg = """

c2obsidian v1.0.0 (Build Date: 2027-01-01 / 1405-10-11)
Copyright (C) 2027 UsaCapitalist

License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Usage:  python c2obsidian.py <source_dir> <vault_dir> [-I dir] [-D NAME[=V]]
Needs:  pip install libclang


"""
import argparse, json, re, shutil, subprocess, sys
from collections import defaultdict
from pathlib import Path
from clang.cindex import Index, CursorKind as K, TranslationUnit, StorageClass

# ---------------- settings ----------------
C_STANDARD = "gnu11"
TARGET = None               # e.g. "arm-none-eabi" for STM32 projects
EXTRA_INCLUDES = []         # toolchain headers, e.g. CMSIS / HAL folders
USER_MARK = "<!-- user-notes: everything below is kept on re-run -->"
GEN_MARK = "generator: c2obsidian"


def system_includes():
    """Compiler built-in headers (stddef.h, stdint.h)."""
    for cmd in (["clang", "-print-resource-dir"], ["gcc", "-print-file-name=include"]):
        if shutil.which(cmd[0]):
            p = Path(subprocess.run(cmd, capture_output=True, text=True).stdout.strip())
            p = p / "include" if cmd[0] == "clang" else p
            if p.is_dir():
                return [str(p)]
    return []


class Project:
    def __init__(self, src, includes, defines):
        self.src = src.resolve()
        self.files = sorted(p for p in self.src.rglob("*") if p.suffix.lower() in (".c", ".h"))
        dirs = {str(p.parent) for p in self.files if p.suffix.lower() == ".h"}
        self.args = ["-x", "c", f"-std={C_STANDARD}"] + ([f"--target={TARGET}"] if TARGET else [])
        self.args += [f"-I{d}" for d in includes + EXTRA_INCLUDES + sorted(dirs)]
        self.args += [f"-isystem{d}" for d in system_includes()] + [f"-D{d}" for d in defines]
        self.funcs, self.diags, self.includes = {}, set(), defaultdict(set)
        self.types, self.globals, self.macros = {}, {}, {}
        stems = defaultdict(set)
        for f in self.files:
            if f.suffix.lower() == ".c":
                stems[f.stem].add(f)
        self.dup_stems = {s for s, v in stems.items() if len(v) > 1}

    def rel(self, location):
        """Path relative to the project, or None for system/external files."""
        if not location.file:
            return None
        try:
            return Path(location.file.name).resolve().relative_to(self.src).as_posix()
        except ValueError:
            return None

    def module(self, rel):
        p = Path(rel)
        return "__".join(p.with_suffix("").parts) if p.stem in self.dup_stems else p.stem

    def parse(self):
        index = Index.create()
        # .c files first; then headers that no .c file pulled in
        seen = set()
        for f in sorted(self.files, key=lambda p: p.suffix.lower() != ".c"):
            if f.suffix.lower() == ".h" and f.relative_to(self.src).as_posix() in seen:
                continue
            tu = index.parse(str(f), self.args,
                             options=TranslationUnit.PARSE_DETAILED_PROCESSING_RECORD)
            for d in tu.diagnostics:
                if d.severity >= 3:
                    self.diags.add(f"{d.location.file}:{d.location.line}: {d.spelling}")
            for inc in tu.get_includes():
                a, b = self.rel(inc.location), self.rel_path(inc.include.name)
                if a:
                    self.includes[a].add(b or inc.include.name)
                if b:
                    seen.add(b)
            self.walk(tu.cursor)

    def rel_path(self, name):
        try:
            return Path(name).resolve().relative_to(self.src).as_posix()
        except ValueError:
            return None

    def walk(self, root):
        for c in root.get_children():
            rel = self.rel(c.location)
            if not rel:
                continue
            if c.kind == K.FUNCTION_DECL and c.is_definition():
                if c.get_usr() not in self.funcs:
                    self.funcs[c.get_usr()] = self.function(c, rel)
            elif c.kind == K.VAR_DECL and c.storage_class != StorageClass.EXTERN:
                self.globals[c.get_usr()] = (c.spelling, c.type.spelling, rel, c.location.line)
            elif c.kind in (K.STRUCT_DECL, K.UNION_DECL, K.ENUM_DECL, K.TYPEDEF_DECL):
                if c.spelling and (c.kind == K.TYPEDEF_DECL or c.is_definition()):
                    self.types[(c.spelling, rel)] = self.source(c)
            elif c.kind == K.MACRO_DEFINITION:
                text = self.source(c)
                if text.strip() != c.spelling:          # skip include guards
                    self.macros[(c.spelling, rel)] = text

    def source(self, c):
        s, e = c.extent.start, c.extent.end
        if not s.file:
            return c.spelling
        return Path(s.file.name).read_bytes()[s.offset:e.offset].decode("utf-8", "replace")

    def text(self, c, limit=90):
        t = " ".join(self.source(c).split()).replace("`", "'")
        return t if len(t) <= limit else t[:limit] + " ..."

    def function(self, c, rel):
        try:
            comment = c.raw_comment or ""
        except UnicodeDecodeError:
            comment = ""
        f = dict(usr=c.get_usr(), name=c.spelling, file=rel, line=c.extent.start.line,
                 end=c.extent.end.line, module=self.module(rel), code=self.source(c),
                 static=c.storage_class == StorageClass.STATIC, comment=comment,
                 signature=f"{c.result_type.spelling} {c.displayname}",
                 params=[(a.spelling, a.type.spelling) for a in c.get_arguments()],
                 returns=c.result_type.spelling, calls=[], indirect=[], refs=set(),
                 reads=set(), writes=set(), types=set(), macros=set(), flow=[])
        words = {t.spelling for t in c.get_tokens()}
        f["macros"] = words
        body = [x for x in c.get_children() if x.kind == K.COMPOUND_STMT]
        for x in c.walk_preorder():
            if x.kind == K.TYPE_REF:
                f["types"].add(x.spelling.split()[-1])
        if body:
            self.scan(body[0], f)
            f["flow"] = self.flow(body[0])
        return f

    def scan(self, c, f, write=False):
        """Collect calls (in execution order), global accesses and function references."""
        kids = list(c.get_children())
        if c.kind == K.CALL_EXPR:
            ref = c.referenced
            for a in kids[1:]:
                self.scan(a, f)
            if ref is not None and ref.kind == K.FUNCTION_DECL:
                f["calls"].append((ref.get_usr(), ref.spelling, c.location.line))
            elif kids:
                f["indirect"].append((self.text(kids[0]), c.location.line))
                self.scan(kids[0], f)
            return
        if c.kind == K.DECL_REF_EXPR and c.referenced is not None:
            ref = c.referenced
            if ref.kind == K.FUNCTION_DECL:
                f["refs"].add((ref.get_usr(), ref.spelling))
            elif ref.kind == K.VAR_DECL and ref.semantic_parent.kind == K.TRANSLATION_UNIT:
                f["writes" if write else "reads"].add(ref.spelling)
            return
        written = set()
        if c.kind == K.COMPOUND_ASSIGNMENT_OPERATOR:
            written = {0}
        elif c.kind == K.BINARY_OPERATOR and len(kids) == 2:
            end = kids[0].extent.end.offset
            op = next((t.spelling for t in c.get_tokens() if t.extent.start.offset >= end), "")
            if op == "=":
                written = {0}
        elif c.kind == K.UNARY_OPERATOR:
            toks = [t.spelling for t in c.get_tokens()]
            if toks and ("++" in (toks[0], toks[-1]) or "--" in (toks[0], toks[-1])):
                written = {0}
        for i, k in enumerate(kids):
            # in a[i] = x only the base is written, not the index
            w = i in written or (write and not (c.kind == K.ARRAY_SUBSCRIPT_EXPR and i == 1))
            self.scan(k, f, w)

    def flow(self, c, depth=0):
        """Readable control-flow outline: list of (depth, text, line)."""
        out, kids, line = [], list(c.get_children()), c.location.line
        add = lambda text, d=depth: out.append((d, text, line))
        sub = lambda n, d=depth + 1: out.extend(self.flow(n, d))
        if c.kind == K.COMPOUND_STMT:
            for k in kids:
                sub(k, depth)
        elif c.kind == K.IF_STMT:
            add(f"**if** `{self.text(kids[0])}`")
            sub(kids[1])
            if len(kids) > 2:
                add("**else**")
                sub(kids[2])
        elif c.kind in (K.WHILE_STMT, K.SWITCH_STMT):
            word = "while" if c.kind == K.WHILE_STMT else "switch"
            add(f"**{word}** `{self.text(kids[0])}`")
            sub(kids[-1])
        elif c.kind == K.FOR_STMT:
            head = self.source(c)[: kids[-1].extent.start.offset - c.extent.start.offset]
            add(f"**loop** `{' '.join(head.split())}`")
            sub(kids[-1])
        elif c.kind == K.DO_STMT:
            add("**do**")
            sub(kids[0])
            add(f"**while** `{self.text(kids[1])}`")
        elif c.kind == K.CASE_STMT:
            add(f"**case** `{self.text(kids[0])}`")
            sub(kids[-1])
        elif c.kind == K.DEFAULT_STMT:
            add("**default**")
            sub(kids[-1])
        elif c.kind == K.LABEL_STMT:
            add(f"**label** `{c.spelling}`")
            for k in kids:
                sub(k, depth)
        else:
            add(f"`{self.text(c)}`")
        return out


# ---------------- writers ----------------
def safe(name):
    return re.sub(r'[\\/:*?"<>|#^\[\]]', "_", name)


def write_note(path, body):
    """Regenerate a note but keep whatever the user wrote under USER_MARK."""
    user = "\n"
    if path.exists():
        old = path.read_text(encoding="utf-8")
        if USER_MARK in old:
            user = old.split(USER_MARK, 1)[1]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{body.rstrip()}\n\n## یادداشت‌های من\n{USER_MARK}{user}", encoding="utf-8")


def export(p, vault):
    vault.mkdir(parents=True, exist_ok=True)
    funcs = p.funcs
    # stable, unique note path per function
    taken, note = set(), {}
    for u, f in sorted(funcs.items(), key=lambda kv: (kv[1]["file"], kv[1]["line"])):
        path = f"{safe(f['module'])}/{safe(f['name'])}"
        if path.lower() in taken:
            path += f"__{safe(f['file'])}"
        taken.add(path.lower())
        note[u] = path
    link = lambda u, name: f"[[{note[u]}|{name}]]" if u in note else f"`{name}` (external)"
    callers, edges = defaultdict(set), set()
    for u, f in funcs.items():
        for cu, _, _ in f["calls"]:
            if cu in funcs:
                callers[cu].add(u)
                edges.add((u, cu, "call"))
        for ru, _ in f["refs"]:
            if ru in funcs:
                callers[ru].add(u)
                edges.add((u, ru, "pointer"))
    written = set()

    for u, f in funcs.items():
        L = ["---", GEN_MARK, f"module: {json.dumps(f['module'])}",
             f"file: {json.dumps(f['file'])}", f"lines: \"{f['line']}-{f['end']}\"",
             f"static: {str(f['static']).lower()}", "tags: [c/function]", "---",
             f"# {f['name']}", "", f"ماژول: [[{safe(f['module'])}/_{safe(f['module'])}|{f['module']}]]",
             "", "```c", f["signature"], "```"]
        if f["comment"]:
            L += ["", "## توضیح کد", "```text", f["comment"], "```"]
        if f["params"]:
            L += ["", "## ورودی‌ها"] + [f"- `{t} {n}`" for n, t in f["params"]]
        L += ["", f"خروجی: `{f['returns']}`", "", "## روند اجرا"]
        L += [f"{'  ' * d}- {t} <small>L{n}</small>" for d, t, n in f["flow"]] or ["- (empty)"]
        L += ["", "## فراخوانی‌ها (به ترتیب ظاهر شدن در کد)"]
        L += [f"{i}. {link(cu, n)} — L{ln}" for i, (cu, n, ln) in enumerate(f["calls"], 1)] or ["- ندارد"]
        if f["indirect"]:
            L += ["", "## فراخوانی غیرمستقیم (مقصد در تحلیل ایستا معلوم نیست)"]
            L += [f"- `{e}` — L{ln}" for e, ln in f["indirect"]]
        if f["refs"]:
            L += ["", "## توابعی که به صورت اشاره‌گر استفاده شده‌اند"]
            L += [f"- {link(ru, n)}" for ru, n in sorted(f["refs"])]
        L += ["", "## فراخواننده‌ها"]
        L += [f"- {link(c, funcs[c]['name'])}" for c in sorted(callers[u])] or ["- در این پروژه یافت نشد"]
        for title, key in (("خوانده می‌شود", "reads"), ("نوشته می‌شود", "writes")):
            if f[key]:
                L += ["", f"## متغیر سراسری: {title}"] + [f"- `{g}`" for g in sorted(f[key])]
        used = [(kind, n, r) for kind, table, words in
                (("type", p.types, f["types"]), ("macro", p.macros, f["macros"]))
                for (n, r) in table if n in words]
        if used:
            L += ["", "## وابستگی به نوع‌ها و ماکروها"]
            L += [f"- {kind} `{n}` از [[{safe(p.module(r))}/_{safe(p.module(r))}|{r}]]"
                  for kind, n, r in sorted(set(used))]
        L += ["", "## کد منبع", "````c", f["code"], "````"]
        path = vault / f"{note[u]}.md"
        write_note(path, "\n".join(L))
        written.add(path)

    modules = defaultdict(list)
    for f in p.files:
        modules[p.module(f.relative_to(p.src).as_posix())].append(f.relative_to(p.src).as_posix())
    known = {x.relative_to(p.src).as_posix() for x in p.files}
    mod_link = lambda r: f"[[{safe(p.module(r))}/_{safe(p.module(r))}|{r}]]"
    for m, files in modules.items():
        L = ["---", GEN_MARK, "tags: [c/module]", "---", f"# {m}", "", "## فایل‌ها"]
        L += [f"- `{x}`" for x in files]
        L += ["", "## وابستگی‌ها (include)"]
        incs = sorted({i for x in files for i in p.includes.get(x, ()) if i not in files})
        L += [f"- {mod_link(i)}" if i in known else f"- `{Path(i).name}` (external)"
              for i in incs] or ["- ندارد"]
        L += ["", "## توابع"]
        L += [f"- {link(u, f['name'])}" for u, f in funcs.items() if f["module"] == m] or ["- ندارد"]
        gl = [g for g in p.globals.values() if p.module(g[2]) == m]
        if gl:
            L += ["", "## متغیرهای سراسری"] + [f"- `{t} {n}` — {r}:{ln}" for n, t, r, ln in sorted(gl)]
        for title, table in (("نوع‌ها", p.types), ("ماکروها", p.macros)):
            items = [(n, src) for (n, r), src in table.items() if p.module(r) == m]
            if items:
                L += ["", f"## {title}"]
                for n, src in items:
                    prefix = "#define " if table is p.macros else ""
                    L += [f"### {n}", "````c", prefix + src, "````"]
        path = vault / safe(m) / f"_{safe(m)}.md"
        write_note(path, "\n".join(L))
        written.add(path)

    L = ["---", GEN_MARK, "---", "# نقشه پروژه", "", "## ماژول‌ها"]
    L += [f"- [[{safe(m)}/_{safe(m)}|{m}]]" for m in sorted(modules)]
    L += ["", "## نقاط ورود (بدون فراخواننده)"]
    L += [f"- {link(u, f['name'])}" for u, f in funcs.items() if not callers[u]] or ["- ندارد"]
    L += ["", "## خطاهای پارس (اگر هست، خروجی ممکن است ناقص باشد)"]
    L += [f"- `{d}`" for d in sorted(p.diags)] or ["- ندارد"]
    write_note(vault / "_index.md", "\n".join(L))
    written.add(vault / "_index.md")

    # notes of removed/renamed functions are archived, never deleted
    stale = 0
    for old in list(vault.rglob("*.md")):
        if old not in written and "_archive" not in old.parts \
                and GEN_MARK in old.read_text(encoding="utf-8", errors="replace")[:200]:
            dest = vault / "_archive" / old.relative_to(vault)
            dest.parent.mkdir(parents=True, exist_ok=True)
            old.replace(dest)
            stale += 1

    # machine-readable graph (input of stage 2) + Mermaid call graph
    ids = {u: f"n{i}" for i, u in enumerate(funcs)}
    graph = dict(nodes=[dict(id=ids[u], name=f["name"], module=f["module"], file=f["file"],
                             line=f["line"]) for u, f in funcs.items()],
                 edges=[dict(source=ids[a], target=ids[b], kind=k) for a, b, k in sorted(edges)])
    (vault / "graph.json").write_text(json.dumps(graph, indent=2), encoding="utf-8")
    mm = ["flowchart LR"] + [f'  {ids[u]}["{f["name"]}"]' for u, f in funcs.items()]
    mm += [f"  {ids[a]} {'-->' if k == 'call' else '-.->'} {ids[b]}" for a, b, k in sorted(edges)]
    (vault / "callgraph.mmd").write_text("\n".join(mm) + "\n", encoding="utf-8")
    return len(funcs), len(modules), len(edges), stale


def main():
    
    print(l_msg)
    
    ap = argparse.ArgumentParser(description="C project to Obsidian vault")
    ap.add_argument("source", type=Path)
    ap.add_argument("vault", type=Path)
    ap.add_argument("-I", dest="inc", action="append", default=[])
    ap.add_argument("-D", dest="defs", action="append", default=[])
    a = ap.parse_args()
    if not a.source.is_dir():
        sys.exit("source directory not found")
    p = Project(a.source, [str(Path(i).resolve()) for i in a.inc], a.defs)
    p.parse()
    n, m, e, s = export(p, a.vault)
    print(f"functions={n} modules={m} links={e} archived={s} parse_errors={len(p.diags)}")


if __name__ == "__main__":
    main()
