// @ts-check
// The order of the documentation: concepts before guides, guides before
// reference.

/** @type {import('@docusaurus/plugin-content-docs').SidebarsConfig} */
const sidebars = {
  docs: [
    'intro',
    'getting-started',
    {
      type: 'category',
      label: 'Concepts',
      link: {type: 'doc', id: 'concepts/index'},
      items: [
        'concepts/actions',
        'concepts/groups',
        'concepts/arguments',
        'concepts/architectures',
        'concepts/layers',
        'concepts/allow-and-deny-lists',
      ],
    },
    {
      type: 'category',
      label: 'Runtime guides',
      link: {type: 'doc', id: 'guides/index'},
      items: ['guides/systemd', 'guides/docker', 'guides/kubernetes'],
    },
    'testing',
    {
      type: 'category',
      label: 'Maintaining policies',
      link: {type: 'doc', id: 'maintaining/index'},
      items: [
        'maintaining/baseline-updates',
        'maintaining/digest-pins',
        'maintaining/new-releases',
        'maintaining/reviewing-changes',
      ],
    },
    {
      type: 'category',
      label: 'Reference',
      link: {type: 'doc', id: 'reference/index'},
      items: [
        'reference/policy-schema',
        'reference/cli',
        'reference/diagnostics',
        'reference/baselines',
        'reference/groups',
      ],
    },
  ],
};

export default sidebars;
