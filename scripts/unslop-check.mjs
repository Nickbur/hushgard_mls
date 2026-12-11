// Unslop check: the mechanical half of the rules that keep a product from reading or looking like AI output.
// It fails `npm run build` on characters people don't type on a keyboard, marker words in the product's copy,
// CSS habits (`transition: all`, `!important`, a huge `z-index`), fonts picked by inertia and lint exceptions
// without a reason. Template constructions only produce warnings: a regex can't tell them from a plain sentence.
//
// `unslop.config.json` at the repository root says what is scanned:
//   roots         folders and files to scan, as paths from the repository root
//   extensions    file types to read
//   exclude       paths (or folder prefixes) to leave out
//   copy          paths (or folder prefixes) holding human-facing copy; only they get the word checks
//   rules         `false` switches a group off: characters, words, constructions, css, fonts, lintReasons
//   allowWords    words or phrases the word check lets through, such as a product name
//   allowedFonts  fonts from the inertia list that the design system picked on purpose
//
// One finding is waived by a marker with a reason on the same or the previous line, in the file's comment
// syntax: `unslop-allow: <reason>`.
//
// A Rust file keeps its interface copy in string literals, so in a Rust copy file only the text inside them
// gets the word checks; its comments and code still get the character check.
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { extname, join, relative, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

export const CONFIG_FILE = 'unslop.config.json';

export const DEFAULT_CONFIG = {
    roots: ['src'],
    extensions: [
        '.ts',
        '.tsx',
        '.js',
        '.mjs',
        '.cjs',
        '.vue',
        '.astro',
        '.json',
        '.css',
        '.scss',
        '.html',
        '.md',
        '.mdx',
        '.yml',
        '.yaml',
        '.rs',
    ],
    exclude: [],
    copy: [],
    rules: { characters: true, words: true, constructions: true, css: true, fonts: true, lintReasons: true },
    allowWords: [],
    allowedFonts: [],
};

const LIST_KEYS = ['roots', 'extensions', 'exclude', 'copy', 'allowWords', 'allowedFonts'];

// Generated and vendored folders never hold the product's own text.
const SKIPPED_DIRS = new Set(['node_modules', '.git', 'dist', 'dev-dist', 'coverage', 'target', 'gen', '.astro']);

const CODE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs', '.vue', '.astro']);
const STYLE_EXTENSIONS = new Set(['.css', '.scss', '.vue', '.astro', '.html']);
const FONT_EXTENSIONS = new Set([...STYLE_EXTENSIONS, '.ts', '.tsx', '.js', '.mjs', '.json', '.rs']);
const MARKDOWN_EXTENSIONS = new Set(['.md', '.mdx']);
const MARKUP_EXTENSIONS = new Set(['.astro', '.vue', '.html']);

// Characters a person doesn't type on a standard keyboard, as code point ranges with the fix to suggest.
// Letters of any language, currency signs, units and the copyright sign are not on the list.
const CHARACTER_RULES = [
    [0x2014, 0x2014, 'em dash: write " - " or rephrase'],
    [0x2013, 0x2013, 'en dash: write "-"'],
    [0x2212, 0x2212, 'minus sign: write "-"'],
    [0x2011, 0x2011, 'non-breaking hyphen: write "-"'],
    [0x00ab, 0x00ab, 'guillemet: write a straight quote'],
    [0x00bb, 0x00bb, 'guillemet: write a straight quote'],
    [0x201c, 0x201e, 'curly quote: write a straight quote'],
    [0x2018, 0x2019, 'curly apostrophe: write a straight one'],
    [0x2026, 0x2026, 'ellipsis character: write "..."'],
    [0x00b7, 0x00b7, 'middle dot: write "-", a comma or "/"'],
    [0x2022, 0x2022, 'bullet: write "-"'],
    [0x00d7, 0x00d7, 'multiplication sign: write "x"'],
    [0x2248, 0x2248, 'almost-equal sign: write "~" or words'],
    [0x2260, 0x2260, 'not-equal sign: write "!=" or words'],
    [0x2264, 0x2265, 'comparison sign: write "<=" / ">=" or words'],
    [0x00a0, 0x00a0, 'non-breaking space: write a plain space'],
    [0x202f, 0x202f, 'narrow no-break space: write a plain space'],
    [0x200b, 0x200d, 'zero-width character: remove it'],
    [0x2060, 0x2060, 'word joiner: remove it'],
    [0xfeff, 0xfeff, 'byte-order mark: remove it'],
    [0x2190, 0x21ff, 'arrow: write "->" or words'],
    [0x2500, 0x257f, 'box-drawing character: write plain text'],
    [0x25a0, 0x25ff, 'geometric shape: write words'],
    [0x2600, 0x27bf, 'pictograph: write words'],
    [0x2b00, 0x2bff, 'pictograph: write words'],
    [0xfe0f, 0xfe0f, 'emoji variation selector: remove the emoji'],
    [0x1f000, 0x1faff, 'emoji: write words'],
];

const codePoint = (code) => `\\u{${code.toString(16)}}`;

const CHARACTER_PATTERN = new RegExp(
    `[${CHARACTER_RULES.map(([from, to]) => (from === to ? codePoint(from) : `${codePoint(from)}-${codePoint(to)}`)).join('')}]`,
    'gu',
);

// Marker words and phrases of AI copy, English and Russian. Matching ignores case and needs a non-letter on
// both sides, so "unlock" doesn't fire inside "unlockable" or "реально" inside "реальность".
const MARKER_WORDS = [
    'delv(?:e|es|ed|ing)',
    'leverag(?:e|es|ed|ing)',
    'utiliz(?:e|es|ed|ing|ation)',
    'harness(?:es|ed|ing)?',
    'unlock(?:s|ed|ing)?',
    'unleash(?:es|ed|ing)?',
    'elevat(?:e|es|ed|ing)',
    'empower(?:s|ed|ing|ment)?',
    'streamlin(?:e|es|ed|ing)',
    'supercharg(?:e|es|ed|ing)',
    'revolutioni[sz](?:e|es|ed|ing)',
    'transform(?:s|ed|ing|ative)?',
    'reimagin(?:e|es|ed|ing)',
    'redefin(?:e|es|ed|ing)',
    'foster(?:s|ed|ing)?',
    'bolster(?:s|ed|ing)?',
    'embark(?:s|ed|ing)?',
    'navigat(?:e|es|ed|ing)',
    'craft(?:s|ed|ing)?',
    'curat(?:e|es|ed|ing)',
    'showcas(?:e|es|ed|ing)',
    'underscor(?:e|es|ed|ing)',
    'resonat(?:e|es|ed|ing)',
    'boost(?:s|ed|ing)?',
    'enhanc(?:e|es|ed|ing|ement|ements)',
    'facilitat(?:e|es|ed|ing)',
    'seamless(?:ly)?',
    'robust',
    'powerful',
    'effortless(?:ly)?',
    'intuitive(?:ly)?',
    'comprehensive',
    'cutting-edge',
    'state-of-the-art',
    'next-generation',
    'innovative',
    'game-changing',
    'world-class',
    'best-in-class',
    'unparalleled',
    'vibrant',
    'dynamic',
    'pivotal',
    'crucial(?:ly)?',
    'vital',
    'essential(?:ly)?',
    'meticulous(?:ly)?',
    'nuanced',
    'holistic',
    'bespoke',
    'tailored',
    'sleek',
    'blazing-fast',
    'ever-evolving',
    'tapestry',
    'testament',
    'realm',
    'landscape',
    'journey',
    'synergy',
    'paradigm',
    'game-changer',
    'beacon',
    'cornerstone',
    'treasure trove',
    'peace of mind',
    'insights?',
    'moreover',
    'furthermore',
    'additionally',
    'notably',
    'importantly',
    'interestingly',
    "in today's fast-paced world",
    "it's worth noting",
    "it's important to note",
    'plays? a crucial role',
    'when it comes to',
    'a wide range of',
    'to the next level',
    'ahead of the curve',
    'look no further',
    'the power of',
    'at its core',
    'the best of both worlds',
    'great question',
    'i hope this helps',
    'let me know if',
    'in conclusion',
    'ultimately',
    'in summary',
    'overall',
    'actually',
    'simply',
    'really',
    'genuinely',
    'truly',
    'absolutely',
    'incredibly',
    'literally',
    'can help',
    'potentially',
    'arguably',
    'excited to announce',
    'thrilled to',
    'amazing',
    'awesome',
    'everything you need',
    'all-in-one',
    "you'll ever need",
    'tired of',
    'struggling with',
    "let's be honest",
    'real talk',
    'we understand how',
    "don't worry",
    'you deserve',
    'numerous',
    'countless',
    'a variety of',
    'various',
    'studies show',
    'experts agree',
    'oops',
    "you're all set",
    'hang tight',
    'go premium',
    'please',
    'явля(?:ет|ют)ся',
    'данн(?:ый|ая|ое|ого|ой|ом|ую)',
    'осуществл\\p{L}*',
    'обеспечива\\p{L}*',
    'реализовать',
    'в рамках',
    'посредством',
    'в целях',
    'бесшовн\\p{L}*',
    'мощн(?:ый|ая|ое|ые|ого|ой|ом|ым|ых|ую)',
    'интуитивно понятн\\p{L}*',
    'комплексн\\p{L}*',
    'инновационн\\p{L}*',
    'передов\\p{L}*',
    'уникальн\\p{L}*',
    'революционн\\p{L}*',
    'раскр\\p{L}* потенциал',
    'на новый уровень',
    'погруз(?:иться|имся|итесь)',
    'инсайт\\p{L}*',
    'незаменим\\p{L}* помощник\\p{L}*',
    'идеальн\\p{L}* решени\\p{L}*',
    'кроме того',
    'более того',
    'помимо этого',
    'примечательно',
    'важно отметить',
    'стоит отметить',
    'в современном мире',
    'в эпоху цифровых технологий',
    'играет ключевую роль',
    'не секрет, что',
    'давайте разбер[её]мся',
    'широк\\p{L}* спектр\\p{L}*',
    'с л[её]гкостью',
    'без лишних усилий',
    'в один клик',
    'и многое другое',
    'отличный вопрос',
    'надеюсь, это поможет',
    'подводя итог',
    'в заключение',
    'таким образом',
    'действительно',
    'по-настоящему',
    'реально',
    'абсолютно',
    'невероятно',
    'буквально',
    'может помочь',
    'потенциально',
    'в некоторых случаях',
    'как правило',
    'рады представить',
    'устали от',
    'давайте честно',
    'не волнуйтесь',
    'вы заслуживаете',
    'мы понимаем',
    'многочисленн\\p{L}*',
    'множество',
    'различн\\p{L}*',
    'исследования показывают',
    'упс',
    'пожалуйста',
];

// Template constructions; only warnings, a person checks each one.
const CONSTRUCTIONS = [
    'not (?:just|only|merely)',
    "it's not about",
    "isn't about",
    "whether you're",
    'imagine (?:a|an|if|what|the)',
    "here's the (?:thing|catch|kicker|deal)",
    'where \\p{L}+ meets',
    'in other words',
    'simply put',
    'the best part',
    'this means',
    'with \\p{L}+, you can',
    'не просто',
    'не только',
    'представьте',
    'проще говоря',
    'иными словами',
    'вот в ч[её]м дело',
    'встречается с',
    'это позволяет',
    'именно поэтому',
    'вот почему',
    'с \\p{L}+ вы можете',
];

const phrasePattern = (source) =>
    new RegExp(`(?<![\\p{L}\\p{N}_])(?:${source.replaceAll("'", "['\\u2019]")})(?![\\p{L}\\p{N}_])`, 'giu');

const MARKER_PATTERNS = MARKER_WORDS.map(phrasePattern);
const CONSTRUCTION_PATTERNS = CONSTRUCTIONS.map(phrasePattern);

// `\xHH`, `\uHHHH` or `\u{H...}`, unless the backslash itself is escaped (`\\u2014` is plain text).
const ESCAPED_CHARACTER = /(?<!\\)\\(?:x([0-9a-fA-F]{2})|u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4}))/g;
const ESCAPE_EXTENSIONS = new Set([...CODE_EXTENSIONS, '.json', '.rs']);
const EXCLAMATION = /!(?=[\s"']|$)/g;
const JSON_KEY = /^\s*"(?:[^"\\]|\\.)*"\s*:/;
const INLINE_CODE = /`[^`]*`/g;
const FENCE = /^\s*(?:```|~~~)/;
const FRONTMATTER = /^---\s*$/;
const CODE_BLOCK = /<(style|script)\b/;
// A Rust string opens with `"`, `b"`, `r"`, `br"` or a raw form with hashes (`r#"`); a char literal is one
// character or escape between single quotes, which tells `'"'` from a lifetime such as `'a`.
const RUST_STRING_PREFIX = /^b?r(#*)"|^b"/;
const RUST_CHAR = /^'(?:\\u\{[0-9a-fA-F]{1,6}\}|\\.|[^\\'])'/;
const IDENTIFIER_CHARACTER = /[\p{L}\p{N}_]/u;
const ALLOW_MARKER = /unslop-allow:(.*)$/;
const LINT_DIRECTIVE = /(?:\/\/|\/\*|<!--)\s*eslint-disable(?:-next-line|-line)?\b(.*)$/;
const LINT_REASON = /\s--\s*(.*)$/;
const TRANSITION_ALL = /transition(?:-property)?\s*:\s*all\b/i;
const IMPORTANT = /!\s*important\b/i;
const Z_INDEX = /z-index\s*:\s*(\d+)/gi;

// Fonts every AI reaches for. A design system may still pick one on purpose: `allowedFonts` records that.
const INERTIA_FONTS = new Set(
    [
        'Inter',
        'Geist',
        'Space Grotesk',
        'Roboto',
        'Open Sans',
        'Lato',
        'Montserrat',
        'Poppins',
        'Nunito',
        'Raleway',
        'Work Sans',
        'DM Sans',
        'Plus Jakarta Sans',
        'Manrope',
        'Outfit',
        'Figtree',
        'Sora',
        'Urbanist',
        'Lexend',
        'Satoshi',
        'General Sans',
        'Cabinet Grotesk',
        'Clash Display',
        'Syne',
        'Instrument Serif',
        'Playfair Display',
        'Fraunces',
        'DM Serif Display',
        'Lora',
        'Merriweather',
        'EB Garamond',
        'Cormorant',
        'JetBrains Mono',
        'Geist Mono',
        'Space Mono',
        'IBM Plex Mono',
        'Fira Code',
    ].map((name) => normalizeFont(name)),
);

// Only the first family of a stack is the font the design picked; later ones are fallbacks (a system stack
// lists Roboto for Android, and that's fine).
const FONT_DECLARATIONS = [
    /font-family\s*:\s*([^;{}]+)/gi,
    /--[\w-]*font[\w-]*\s*:\s*([^;{}]+)/gi,
    /fontFamily\s*:\s*['"`]([^'"`]+)/g,
    // A native Rust UI names its font in code: GPUI's `.font_family("<family>")`.
    /font_family\(\s*"([^"]+)"/g,
];
const FONT_PACKAGE = /@fontsource(?:-variable)?\/([a-z0-9-]+)/g;
const GOOGLE_FONT = /fonts\.googleapis\.com\/css2?\?family=([A-Za-z0-9+]+)/g;

function normalizeFont(name) {
    return name
        .toLowerCase()
        .replace(/[\s+-]+/g, ' ')
        .trim();
}

function firstFamily(stack) {
    return stack
        .split(',')[0]
        .trim()
        .replace(/^['"`]+|['"`]+$/g, '');
}

function characterRule(code) {
    return CHARACTER_RULES.find(([from, to]) => code >= from && code <= to);
}

function characterMessage(code) {
    return `U+${code.toString(16).toUpperCase().padStart(4, '0')} ${characterRule(code)[2]}`;
}

function isUnder(file, paths) {
    return paths.some((path) => file === path || file.startsWith(path.endsWith('/') ? path : `${path}/`));
}

function stripCommentEnd(text) {
    return text.replace(/(?:\*\/|-->)\s*$/, '').trim();
}

/** Reads `unslop.config.json` over the defaults; a missing file means the defaults alone. */
export function loadConfig(cwd) {
    const path = join(cwd, CONFIG_FILE);
    let user = {};
    if (existsSync(path)) {
        try {
            user = JSON.parse(readFileSync(path, 'utf8')) ?? {};
        } catch (error) {
            throw new Error(`${CONFIG_FILE}: ${error.message}`, { cause: error });
        }
    }
    const config = { ...DEFAULT_CONFIG, ...user, rules: { ...DEFAULT_CONFIG.rules, ...user.rules } };
    for (const key of LIST_KEYS) {
        if (!Array.isArray(config[key]) || config[key].some((item) => typeof item !== 'string')) {
            throw new Error(`${CONFIG_FILE}: "${key}" must be an array of strings`);
        }
    }
    return config;
}

/** Lists the files to scan as sorted, forward-slash paths from `cwd`. */
export function collectFiles(cwd, config) {
    const extensions = new Set(config.extensions);
    const files = new Set();
    const visit = (absolute) => {
        const file = relative(cwd, absolute).split(sep).join('/');
        if (isUnder(file, config.exclude)) return;
        if (statSync(absolute).isDirectory()) {
            for (const entry of readdirSync(absolute, { withFileTypes: true })) {
                if (!(entry.isDirectory() && SKIPPED_DIRS.has(entry.name))) visit(join(absolute, entry.name));
            }
        } else if (extensions.has(extname(file).toLowerCase())) {
            files.add(file);
        }
    };
    for (const root of config.roots) {
        if (existsSync(join(cwd, root))) visit(join(cwd, root));
    }
    return [...files].sort();
}

/**
 * Markup keeps its copy in the template. Styles, scripts and Astro's frontmatter are code: there
 * `transform` is a CSS property and a trailing `!` asserts a value.
 */
function markupProse(line, extension, state) {
    const first = state.lines === 0;
    state.lines += 1;
    if (extension === '.astro' && FRONTMATTER.test(line) && (first || state.frontmatter)) {
        state.frontmatter = !state.frontmatter;
        return '';
    }
    if (state.frontmatter) return '';
    if (state.block) {
        if (state.block.test(line)) state.block = null;
        return '';
    }
    const open = CODE_BLOCK.exec(line);
    if (!open) return line;
    const close = new RegExp(`</${open[1]}\\s*>`);
    if (!close.test(line.slice(open.index))) state.block = close;
    return '';
}

/**
 * The text inside a Rust line's string literals. Strings and block comments (which nest) may run over
 * several lines, so `state` carries them from line to line. An escape such as `\n` turns into spaces with
 * the code around it: `\nreally` must still read as the word "really".
 */
function rustProse(line, state) {
    let prose = '';
    let at = 0;
    const skip = (length) => {
        prose += ' '.repeat(length);
        at += length;
    };
    while (at < line.length) {
        const rest = line.slice(at);
        if (state.rustComment > 0) {
            if (rest.startsWith('*/') || rest.startsWith('/*')) {
                state.rustComment += rest.startsWith('/*') ? 1 : -1;
                skip(2);
            } else {
                skip(1);
            }
        } else if (state.rustString) {
            if (!state.rustString.raw && rest[0] === '\\') {
                skip(Math.min(2, rest.length));
            } else if (rest.startsWith(state.rustString.close)) {
                skip(state.rustString.close.length);
                state.rustString = null;
            } else {
                prose += rest[0];
                at += 1;
            }
        } else if (rest.startsWith('//')) {
            skip(rest.length);
        } else if (rest.startsWith('/*')) {
            state.rustComment = 1;
            skip(2);
        } else {
            const char = RUST_CHAR.exec(rest);
            const prefix = IDENTIFIER_CHARACTER.test(line[at - 1] ?? '') ? null : RUST_STRING_PREFIX.exec(rest);
            if (char) {
                skip(char[0].length);
            } else if (rest[0] === '"' || prefix) {
                const opening = prefix ? prefix[0] : '"';
                state.rustString = { raw: opening.includes('r'), close: `"${prefix?.[1] ?? ''}` };
                skip(opening.length);
            } else {
                skip(1);
            }
        }
    }
    return prose;
}

/**
 * The human-facing part of a copy line: a JSON line loses its key, Markdown loses code, markup loses its
 * code blocks, Rust keeps only its strings. Removed text turns into spaces, so columns still point at the
 * original line.
 */
function proseOf(line, extension, state) {
    if (MARKDOWN_EXTENSIONS.has(extension)) {
        if (FENCE.test(line)) {
            state.fence = !state.fence;
            return '';
        }
        return state.fence ? '' : line.replace(INLINE_CODE, (code) => ' '.repeat(code.length));
    }
    if (extension === '.json') return line.replace(JSON_KEY, (key) => ' '.repeat(key.length));
    if (MARKUP_EXTENSIONS.has(extension)) return markupProse(line, extension, state);
    if (extension === '.rs') return rustProse(line, state);
    return line;
}

/** Checks one file's text and returns its findings, each with a 1-based line and column. */
export function checkText(file, text, config) {
    const extension = extname(file).toLowerCase();
    const { rules } = config;
    const isCopy = isUnder(file, config.copy);
    const allowWords = new Set(config.allowWords.map((word) => word.toLowerCase()));
    const allowedFonts = new Set(config.allowedFonts.map(normalizeFont));
    const lines = text.split(/\r?\n/);
    const findings = [];
    const report = (index, column, rule, severity, message) =>
        findings.push({ file, line: index + 1, column, rule, severity, message });

    const waived = new Set();
    lines.forEach((line, index) => {
        const marker = ALLOW_MARKER.exec(line);
        if (!marker) return;
        if (stripCommentEnd(marker[1]).length >= 3) {
            waived.add(index);
            waived.add(index + 1);
        } else {
            report(index, marker.index + 1, 'allow', 'error', 'unslop-allow needs a reason after the colon');
        }
    });

    const fontFinding = (index, column, name) => {
        const font = normalizeFont(name);
        if (INERTIA_FONTS.has(font) && !allowedFonts.has(font)) {
            report(
                index,
                column,
                'fonts',
                'error',
                `font "${name}" is picked by inertia: choose it on purpose and list it in allowedFonts, or use another`,
            );
        }
    };

    const state = { fence: false, lines: 0, frontmatter: false, block: null, rustString: null, rustComment: 0 };
    lines.forEach((line, index) => {
        // Fences and code blocks are tracked on every line, waived ones included.
        const prose = isCopy ? proseOf(line, extension, state) : '';
        if (waived.has(index)) return;

        if (rules.characters) {
            for (const match of line.matchAll(CHARACTER_PATTERN)) {
                const code = match[0].codePointAt(0);
                report(index, match.index + 1, 'characters', 'error', characterMessage(code));
            }
            // Written as an escape in code or JSON, the character still reaches the screen, so escapes count too.
            if (ESCAPE_EXTENSIONS.has(extension)) {
                for (const match of line.matchAll(ESCAPED_CHARACTER)) {
                    const code = parseInt(match[1] ?? match[2] ?? match[3], 16);
                    if (characterRule(code)) {
                        report(index, match.index + 1, 'characters', 'error', `escaped ${characterMessage(code)}`);
                    }
                }
            }
        }

        if (rules.lintReasons && CODE_EXTENSIONS.has(extension)) {
            const directive = LINT_DIRECTIVE.exec(line);
            const reason = directive && LINT_REASON.exec(directive[1]);
            if (directive && !(reason && stripCommentEnd(reason[1]).length >= 3)) {
                report(
                    index,
                    directive.index + 1,
                    'lintReasons',
                    'error',
                    'eslint-disable without a reason: end it with "-- <reason>"',
                );
            }
        }

        if (rules.css && STYLE_EXTENSIONS.has(extension)) {
            const transition = TRANSITION_ALL.exec(line);
            if (transition) {
                report(index, transition.index + 1, 'css', 'error', 'transition: all: list the properties instead');
            }
            const important = IMPORTANT.exec(line);
            if (important) {
                report(index, important.index + 1, 'css', 'error', '!important needs "unslop-allow: <reason>"');
            }
            for (const match of line.matchAll(Z_INDEX)) {
                if (Number(match[1]) >= 999) {
                    report(
                        index,
                        match.index + 1,
                        'css',
                        'error',
                        `z-index ${match[1]} needs "unslop-allow: <reason>"`,
                    );
                }
            }
        }

        if (rules.fonts && FONT_EXTENSIONS.has(extension)) {
            // `--app-font-family: Inter` matches two declaration patterns: report each font once per line.
            const candidates = [
                ...FONT_DECLARATIONS.flatMap((pattern) =>
                    [...line.matchAll(pattern)].map((match) => [match.index, firstFamily(match[1])]),
                ),
                ...[...line.matchAll(FONT_PACKAGE), ...line.matchAll(GOOGLE_FONT)].map((match) => [
                    match.index,
                    match[1],
                ]),
            ].sort((a, b) => a[0] - b[0]);
            const seen = new Set();
            for (const [at, name] of candidates) {
                if (!seen.has(normalizeFont(name))) {
                    seen.add(normalizeFont(name));
                    fontFinding(index, at + 1, name);
                }
            }
        }

        if (rules.words && prose) {
            for (const pattern of MARKER_PATTERNS) {
                for (const match of prose.matchAll(pattern)) {
                    if (!allowWords.has(match[0].toLowerCase())) {
                        report(index, match.index + 1, 'words', 'error', `marker word "${match[0]}"`);
                    }
                }
            }
            for (const match of prose.matchAll(EXCLAMATION)) {
                report(index, match.index + 1, 'words', 'error', 'exclamation mark');
            }
        }

        if (rules.constructions && prose) {
            for (const pattern of CONSTRUCTION_PATTERNS) {
                for (const match of prose.matchAll(pattern)) {
                    report(index, match.index + 1, 'constructions', 'warning', `template construction "${match[0]}"`);
                }
            }
        }
    });
    return findings;
}

export function formatFinding({ file, line, column, rule, severity, message }) {
    return `${file}:${line}:${column}  ${severity === 'error' ? 'FAIL' : 'warning'}  ${rule}  ${message}`;
}

/** Scans the repository in `cwd`, prints every finding and returns the exit code: 1 when anything failed. */
export function run({ cwd = process.cwd(), write = (text) => process.stdout.write(text) } = {}) {
    let config;
    try {
        config = loadConfig(cwd);
    } catch (error) {
        write(`FAIL unslop: ${error.message}\n`);
        return 1;
    }
    const files = collectFiles(cwd, config);
    const findings = files.flatMap((file) => checkText(file, readFileSync(join(cwd, file), 'utf8'), config));
    for (const finding of findings) write(`${formatFinding(finding)}\n`);
    const errors = findings.filter((finding) => finding.severity === 'error').length;
    const warnings = findings.length - errors;
    if (errors > 0) {
        write(
            `FAIL unslop: ${errors} errors, ${warnings} warnings in ${files.length} files. ` +
                'Fix them, or waive one with "unslop-allow: <reason>" on the same or the previous line.\n',
        );
        return 1;
    }
    write(`ok unslop: ${files.length} files, ${warnings} warnings\n`);
    return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    process.exitCode = run();
}
