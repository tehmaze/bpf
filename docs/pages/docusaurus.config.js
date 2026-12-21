// @ts-check
// Docusaurus configuration of the documentation site. The site is docs only:
// the docs are served from the root of baseUrl, and there is no blog.

import {dark as prismDark, light as prismLight} from './src/theme-prism/bpf.js';

/** @type {import('@docusaurus/types').Config} */
const config = {
  title: 'tehmaze/bpf docs',
  tagline: 'Pure-Go BPF: classic and extended BPF, seccomp policies',
  favicon: 'img/favicon.svg',

  // GitHub Pages of the repository. The JSON Schema of the policy language
  // is published under the same base (schema/), see .github/workflows/pages.yml.
  url: 'https://bpf.maze.io',
  baseUrl: '/',
  organizationName: 'tehmaze',
  projectName: 'bpf',
  trailingSlash: false,

  onBrokenLinks: 'throw',
  onBrokenAnchors: 'throw',
  onDuplicateRoutes: 'throw',
  markdown: {
    hooks: {
      onBrokenMarkdownLinks: 'throw',
      onBrokenMarkdownImages: 'throw',
    },
  },

  i18n: {
    defaultLocale: 'en',
    locales: ['en'],
  },

  presets: [
    [
      'classic',
      /** @type {import('@docusaurus/preset-classic').Options} */
      ({
        docs: {
          routeBasePath: '/',
          sidebarPath: './sidebars.js',
          // The root shows the latest release (the first entry of
          // versions.json); main is "Next" under /next. make docs-version
          // adds a release, see docs/pages/README.md.
          versions: {
            current: {label: 'Next', path: 'next', banner: 'unreleased'},
          },
          editUrl: 'https://github.com/tehmaze/bpf/edit/main/docs/pages/',
        },
        blog: false,
        theme: {
          customCss: './src/css/custom.css',
        },
      }),
    ],
  ],

  plugins: [
    // Pages show the example policies, the command transcripts and the Go
    // programs from the files the tests check: import FILE?raw gives the
    // file's text.
    function rawImports() {
      return {
        name: 'raw-imports',
        configureWebpack() {
          return {
            module: {
              rules: [{resourceQuery: /raw/, type: 'asset/source'}],
            },
          };
        },
      };
    },
  ],

  themeConfig:
    /** @type {import('@docusaurus/preset-classic').ThemeConfig} */
    ({
      colorMode: {
        defaultMode: 'dark',
        respectPrefersColorScheme: false,
      },
      navbar: {
        // Shown as "bpf_ docs": the bar and "docs" come from custom.css.
        title: 'bpf',
        items: [
          {type: 'docsVersionDropdown', position: 'right'},
          {href: 'https://pkg.go.dev/github.com/tehmaze/bpf', label: 'Go reference', position: 'right'},
          {href: 'https://github.com/tehmaze/bpf', label: 'GitHub', position: 'right'},
        ],
      },
      footer: {
        style: 'dark',
        copyright: `© 2026 Wijnand Modderman-Lenstra. Code and documentation under the MIT licence.`,
      },
      prism: {
        theme: prismLight,
        darkTheme: prismDark,
        additionalLanguages: ['bash', 'ini', 'diff'],
      },
    }),
};

export default config;
