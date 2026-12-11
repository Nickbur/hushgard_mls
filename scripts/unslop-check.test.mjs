import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
    CONFIG_FILE,
    DEFAULT_CONFIG,
    checkText,
    collectFiles,
    formatFinding,
    loadConfig,
    run,
} from './unslop-check.mjs';

// Fixtures build the flagged characters from code points: the file itself never holds them.
const ch = (...codes) => String.fromCodePoint(...codes);
const EM_DASH = ch(0x2014);

const made = [];

function repo(files) {
    const root = mkdtempSync(join(tmpdir(), 'unslop-'));
    made.push(root);
    for (const [path, text] of Object.entries(files)) {
        mkdirSync(dirname(join(root, path)), { recursive: true });
        writeFileSync(join(root, path), text);
    }
    return root;
}

afterEach(() => {
    while (made.length > 0) rmSync(made.pop(), { recursive: true, force: true });
});

const withConfig = (overrides = {}) => ({
    ...DEFAULT_CONFIG,
    ...overrides,
    rules: { ...DEFAULT_CONFIG.rules, ...overrides.rules },
});
const check = (file, text, overrides) => checkText(file, text, withConfig(overrides));
const brief = (findings) => findings.map(({ line, column, rule, severity }) => `${line}:${column} ${rule} ${severity}`);

describe('loadConfig', () => {
    it('falls back to the defaults without a config file', () => {
        expect(loadConfig(repo({}))).toEqual(DEFAULT_CONFIG);
    });

    it('lays the file over the defaults, rule by rule', () => {
        const cwd = repo({ [CONFIG_FILE]: JSON.stringify({ roots: ['docs'], rules: { words: false } }) });
        const config = loadConfig(cwd);
        expect(config.roots).toEqual(['docs']);
        expect(config.rules.words).toBe(false);
        expect(config.rules.characters).toBe(true);
    });

    it('treats a null config as an empty one', () => {
        expect(loadConfig(repo({ [CONFIG_FILE]: 'null' }))).toEqual(DEFAULT_CONFIG);
    });

    it('names the file when its JSON is broken', () => {
        expect(() => loadConfig(repo({ [CONFIG_FILE]: '{' }))).toThrow(/^unslop\.config\.json: /);
    });

    it('rejects a list that is not an array of strings', () => {
        expect(() => loadConfig(repo({ [CONFIG_FILE]: JSON.stringify({ copy: 'docs' }) }))).toThrow(
            '"copy" must be an array of strings',
        );
        expect(() => loadConfig(repo({ [CONFIG_FILE]: JSON.stringify({ allowWords: [1] }) }))).toThrow(
            '"allowWords" must be an array of strings',
        );
    });
});

describe('collectFiles', () => {
    it('walks the roots, skipping generated folders, excluded paths and other file types', () => {
        const cwd = repo({
            'src/a.ts': '',
            'src/B.TS': '',
            'src/notes.md': '',
            'src/logo.png': '',
            'src/node_modules/x.ts': '',
            'src/dist/y.ts': '',
            'src/skip/z.ts': '',
            'other/c.ts': '',
            'README.md': '',
        });
        const config = withConfig({ roots: ['src', 'README.md', 'missing'], exclude: ['src/skip'] });
        expect(collectFiles(cwd, config)).toEqual(['README.md', 'src/B.TS', 'src/a.ts', 'src/notes.md']);
    });
});

describe('checkText: characters', () => {
    it('flags an em dash with its position and the fix', () => {
        const [finding] = check('src/a.ts', `const a = 'x ${EM_DASH} y';`);
        expect(finding).toMatchObject({ line: 1, column: 14, rule: 'characters', severity: 'error' });
        expect(finding.message).toBe('U+2014 em dash: write " - " or rephrase');
    });

    it('flags emoji, arrows, box drawing and invisible spaces', () => {
        const findings = check('src/a.ts', `a ${ch(0x1f680)} ${ch(0x2192)} ${ch(0x2500)} b${ch(0xa0)}c`);
        expect(findings.map((finding) => finding.message.split(' ')[0])).toEqual([
            'U+1F680',
            'U+2192',
            'U+2500',
            'U+00A0',
        ]);
        expect(findings[0].column).toBe(3);
    });

    it('lets letters, the numero sign, the copyright sign and currency through', () => {
        expect(
            check('src/a.ts', `const s = "${ch(0x451, 0x436)} ${ch(0x2116)} 1 ${ch(0xa9)} 2026 ${ch(0x20ac)}5";`),
        ).toEqual([]);
    });

    it('flags a flagged character written as an escape in code and JSON', () => {
        const findings = check('src/a.ts', "const s = 'a \\xb7 b \\u2014 c \\u{1F680}';");
        expect(findings.map((finding) => finding.message.split(' ').slice(0, 2).join(' '))).toEqual([
            'escaped U+00B7',
            'escaped U+2014',
            'escaped U+1F680',
        ]);
        expect(findings[0].column).toBe(14);
        expect(brief(check('src/a.json', '{ "a": "x\\u00a0y" }'))).toEqual(['1:10 characters error']);
    });

    it('leaves alone an escaped backslash, a harmless escape and Markdown', () => {
        expect(check('src/a.ts', "const s = 'a \\\\u2014 \\x41';")).toEqual([]);
        expect(check('docs/a.md', 'Write \\u2014 in code.')).toEqual([]);
    });

    it('stays quiet with the rule switched off', () => {
        expect(check('src/a.ts', `x ${EM_DASH} y`, { rules: { characters: false } })).toEqual([]);
    });
});

describe('checkText: waivers', () => {
    it('waives the line that carries the marker', () => {
        expect(check('src/a.ts', `x ${EM_DASH} y // unslop-allow: quoted from a spec`)).toEqual([]);
    });

    it('waives the line after the marker, and only that one', () => {
        const text = `// unslop-allow: legacy text\nx ${EM_DASH} y\nz ${EM_DASH} w`;
        expect(brief(check('src/a.ts', text))).toEqual(['3:3 characters error']);
    });

    it('fails a marker without a reason', () => {
        expect(brief(check('src/a.css', '/* unslop-allow: */'))).toEqual(['1:4 allow error']);
        expect(brief(check('src/a.vue', '<!-- unslop-allow: -->'))).toEqual(['1:6 allow error']);
    });
});

describe('checkText: lint reasons', () => {
    it('fails an eslint-disable comment without a reason', () => {
        expect(brief(check('src/a.ts', '// eslint-disable-next-line no-console'))).toEqual(['1:1 lintReasons error']);
        expect(brief(check('src/a.js', '/* eslint-disable */'))).toEqual(['1:1 lintReasons error']);
        expect(brief(check('src/a.vue', '<!-- eslint-disable-next-line vue/no-v-html -->'))).toEqual([
            '1:1 lintReasons error',
        ]);
    });

    it('accepts one that ends with a reason', () => {
        expect(check('src/a.ts', '// eslint-disable-next-line no-console -- prints the CLI report')).toEqual([]);
        expect(check('src/a.vue', '<!-- eslint-disable-next-line vue/no-v-html -- sanitized above -->')).toEqual([]);
    });

    it('fails a reason that is too short to say anything', () => {
        expect(brief(check('src/a.ts', '// eslint-disable-line no-console -- x'))).toEqual(['1:1 lintReasons error']);
    });

    it('ignores files that are not code, and the switched-off rule', () => {
        expect(check('src/a.json', '"// eslint-disable-next-line no-console"')).toEqual([]);
        expect(check('src/a.ts', '// eslint-disable-next-line no-console', { rules: { lintReasons: false } })).toEqual(
            [],
        );
    });
});

describe('checkText: css', () => {
    it('fails transition: all and lets a property list through', () => {
        expect(brief(check('src/a.css', '.a { transition: all 0.2s; }'))).toEqual(['1:6 css error']);
        expect(check('src/a.css', '.a { transition: opacity 0.2s; }')).toEqual([]);
    });

    it('fails !important unless a reason waives it', () => {
        expect(brief(check('src/a.scss', '.a { color: red !important; }'))).toEqual(['1:17 css error']);
        expect(
            check('src/a.scss', '.a { color: red !important; } /* unslop-allow: overrides an Ionic shadow part */'),
        ).toEqual([]);
    });

    it('fails a z-index from 999 up', () => {
        expect(brief(check('src/a.vue', '.a { z-index: 999; } .b { z-index: 10; }'))).toEqual(['1:6 css error']);
    });

    it('leaves scripts and the switched-off rule alone', () => {
        expect(check('src/a.ts', 'const css = ".a { transition: all 1s }";')).toEqual([]);
        expect(check('src/a.css', '.a { transition: all 0.2s; }', { rules: { css: false } })).toEqual([]);
    });
});

describe('checkText: fonts', () => {
    it('fails an inertia font at the head of a stack', () => {
        const [finding] = check('src/a.css', 'body { font-family: Inter, sans-serif; }');
        expect(finding).toMatchObject({ column: 8, rule: 'fonts', severity: 'error' });
        expect(finding.message).toContain('"Inter"');
        expect(brief(check('src/a.css', "h1 { font-family: 'Space Grotesk', sans-serif; }"))).toEqual([
            '1:6 fonts error',
        ]);
    });

    it('lets a system stack through even though it lists Roboto', () => {
        const stack = "font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;";
        expect(check('src/a.css', stack)).toEqual([]);
    });

    it('lets a font through that the design system picked on purpose', () => {
        expect(check('src/a.css', 'body { font-family: Inter; }', { allowedFonts: ['inter'] })).toEqual([]);
    });

    it('reports a font once even when two patterns see it', () => {
        expect(brief(check('src/a.css', ':root { --app-font-family: Inter; }'))).toEqual(['1:9 fonts error']);
    });

    it('finds fonts loaded as packages, from Google Fonts and in script styles', () => {
        expect(brief(check('src/main.ts', "import '@fontsource/space-grotesk';"))).toEqual(['1:9 fonts error']);
        expect(brief(check('package.json', '"@fontsource-variable/inter": "5.2.0",'))).toEqual(['1:2 fonts error']);
        const link = '<link href="https://fonts.googleapis.com/css2?family=Open+Sans:wght@400" rel="stylesheet">';
        expect(brief(check('index.html', link))).toEqual(['1:21 fonts error']);
        expect(brief(check('src/a.ts', "const style = { fontFamily: 'Poppins, sans-serif' };"))).toEqual([
            '1:17 fonts error',
        ]);
    });

    it('stays quiet with the rule switched off', () => {
        expect(check('src/a.css', 'body { font-family: Inter; }', { rules: { fonts: false } })).toEqual([]);
    });
});

describe('checkText: words', () => {
    const copy = { copy: ['src/i18n/', 'docs'] };

    it('checks JSON values in copy files and skips their keys', () => {
        const text = '{\n    "cta": "Unlock Pro today!",\n    "unlock": "Get Pro"\n}';
        expect(brief(check('src/i18n/en.json', text, copy))).toEqual(['2:13 words error', '2:29 words error']);
    });

    it('leaves files outside the copy paths alone', () => {
        expect(check('src/a.ts', 'const cta = "Unlock Pro today!";', copy)).toEqual([]);
    });

    it('skips Markdown code, fenced and inline', () => {
        const text = 'We leverage it.\n```\nleverage();\n```\nCall `leverage()` here.';
        expect(brief(check('docs/a.md', text, copy))).toEqual(['1:4 words error']);
    });

    it('reads only the template of an Astro file: frontmatter, styles and scripts are code', () => {
        const text = [
            '---',
            'const last = list.pop()!',
            '---',
            '<h1>Unlock Pro</h1>',
            '<style>',
            '    .card { transform: none; }',
            '</style>',
            '<script',
            '    type="module"',
            '>',
            '    el.style.transform = "none";',
            '</script>',
            '<p>We leverage it.</p>',
        ].join('\n');
        expect(brief(check('src/i18n/Card.astro', text, copy))).toEqual(['4:5 words error', '13:7 words error']);
    });

    it('skips the script and a one-line style block of a Vue file', () => {
        const text = [
            '<template>',
            '    <p>Seamless sync</p>',
            '</template>',
            '<script setup lang="ts">',
            'const seamless = value!',
            '</script>',
            '<style scoped>.a { transform: none; }</style>',
            '<p>Robust</p>',
        ].join('\n');
        expect(brief(check('src/i18n/Sync.vue', text, copy))).toEqual(['2:8 words error', '8:4 words error']);
    });

    it('matches Russian words as whole words', () => {
        const text = 'Это является фактом.\n' + 'Реальность и реально.';
        expect(brief(check('docs/ru.md', text, copy))).toEqual(['1:5 words error', '2:14 words error']);
    });

    it('lets allowed words through', () => {
        expect(check('docs/a.md', 'Harness is the name of my app.', { ...copy, allowWords: ['Harness'] })).toEqual([]);
    });

    it('matches phrases written with a curly apostrophe', () => {
        const rules = check('docs/a.md', `Don${ch(0x2019)}t worry about it.`, copy).map((finding) => finding.rule);
        expect(rules).toEqual(['characters', 'words']);
    });

    it('does not take a comparison for an exclamation', () => {
        expect(check('docs/a.md', 'Use a != b with care.', copy)).toEqual([]);
    });

    it('stays quiet with the rule switched off', () => {
        expect(check('docs/a.md', 'We leverage it!', { ...copy, rules: { words: false } })).toEqual([]);
    });
});

describe('checkText: Rust', () => {
    const copy = { copy: ['src/ui'] };

    it('checks only the string literals of a Rust copy file, not its comments or macros', () => {
        const text = [
            '//! The guide really helps.',
            'let saved = format!("Saved {} rules!", n); // simply',
            'log::info!("really fast");',
        ].join('\n');
        expect(brief(check('src/ui/app.rs', text, copy))).toEqual(['2:36 words error', '3:13 words error']);
        expect(check('src/main.rs', text, copy)).toEqual([]);
    });

    it('follows strings and nested block comments from line to line', () => {
        const text = [
            'let help = "first line \\',
            'seamless second";',
            '/* outer /* inner */ still robust */ let x = "Robust";',
            '/* open',
            'robust */',
        ].join('\n');
        expect(brief(check('src/ui/help.rs', text, copy))).toEqual(['2:1 words error', '3:47 words error']);
    });

    it('reads raw and byte strings, drops escapes and tells char literals from lifetimes', () => {
        const text = [
            `let q = '"'; let r = r#"a "quoted" leverage"#; fn f<'a>(s: &'a str) {}`,
            'let b = b"really"; let e = "one\\nreally";',
        ].join('\n');
        expect(brief(check('src/ui/strings.rs', text, copy))).toEqual([
            '1:36 words error',
            '2:11 words error',
            '2:34 words error',
        ]);
    });

    it('flags a flagged character written as a Rust escape in any Rust file', () => {
        const [finding] = check('src/main.rs', 'let dash = "\\u{2014}";');
        expect(finding).toMatchObject({ line: 1, column: 13, rule: 'characters', severity: 'error' });
        expect(finding.message).toBe('escaped U+2014 em dash: write " - " or rephrase');
    });

    it('finds an inertia font named in GPUI code and lets the theme font through', () => {
        expect(brief(check('src/ui/theme.rs', 'div().font_family("Inter")'))).toEqual(['1:7 fonts error']);
        expect(check('src/ui/theme.rs', 'div().font_family(theme.mono_font_family.clone())')).toEqual([]);
    });
});

describe('checkText: constructions', () => {
    it('warns about a template construction without failing', () => {
        expect(brief(check('docs/a.md', 'It is not just a tracker.', { copy: ['docs'] }))).toEqual([
            '1:7 constructions warning',
        ]);
    });

    it('stays quiet with the rule switched off', () => {
        const overrides = { copy: ['docs'], rules: { constructions: false } };
        expect(check('docs/a.md', 'It is not just a tracker.', overrides)).toEqual([]);
    });
});

describe('formatFinding', () => {
    it('prints FAIL for errors and warning for warnings', () => {
        const finding = { file: 'src/a.ts', line: 2, column: 5, rule: 'css', severity: 'error', message: 'msg' };
        expect(formatFinding(finding)).toBe('src/a.ts:2:5  FAIL  css  msg');
        expect(formatFinding({ ...finding, severity: 'warning' })).toBe('src/a.ts:2:5  warning  css  msg');
    });
});

describe('run', () => {
    const output = () => {
        const lines = [];
        return { lines, write: (text) => lines.push(text) };
    };

    it('passes a clean repository', () => {
        const cwd = repo({ [CONFIG_FILE]: JSON.stringify({ roots: ['src'] }), 'src/a.ts': 'export const a = 1;\n' });
        const out = output();
        expect(run({ cwd, write: out.write })).toBe(0);
        expect(out.lines).toEqual(['ok unslop: 1 files, 0 warnings\n']);
    });

    it('passes with warnings only and prints them', () => {
        const cwd = repo({
            [CONFIG_FILE]: JSON.stringify({ roots: ['docs'], copy: ['docs'] }),
            'docs/a.md': 'It is not just a tracker.\n',
        });
        const out = output();
        expect(run({ cwd, write: out.write })).toBe(0);
        expect(out.lines[0]).toContain('docs/a.md:1:7  warning  constructions');
        expect(out.lines[1]).toBe('ok unslop: 1 files, 1 warnings\n');
    });

    it('fails on errors and says how to waive one', () => {
        const cwd = repo({ [CONFIG_FILE]: JSON.stringify({ roots: ['src'] }), 'src/a.ts': `x ${EM_DASH} y\n` });
        const out = output();
        expect(run({ cwd, write: out.write })).toBe(1);
        expect(out.lines[0]).toContain('src/a.ts:1:3  FAIL  characters');
        expect(out.lines[1]).toMatch(/^FAIL unslop: 1 errors, 0 warnings in 1 files\. /);
    });

    it('fails on a broken config', () => {
        const out = output();
        expect(run({ cwd: repo({ [CONFIG_FILE]: '{' }), write: out.write })).toBe(1);
        expect(out.lines[0]).toMatch(/^FAIL unslop: unslop\.config\.json: /);
    });

    it('prints to stdout by default', () => {
        const write = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
        const cwd = repo({ [CONFIG_FILE]: JSON.stringify({ roots: ['src'] }), 'src/a.ts': 'export {};\n' });
        expect(run({ cwd })).toBe(0);
        expect(write).toHaveBeenCalledWith('ok unslop: 1 files, 0 warnings\n');
        write.mockRestore();
    });
});
