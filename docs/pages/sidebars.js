// @ts-check
// The order of the documentation: the library, then one section per part.
// Every part starts with getting started, then concepts.
// Within seccomp, concepts come before guides and guides before reference.

/** @type {import('@docusaurus/plugin-content-docs').SidebarsConfig} */
const sidebars = {
  docs: [
    'intro',
    {
      type: 'category',
      label: 'Classic BPF',
      link: {type: 'doc', id: 'cbpf/index'},
      items: ['cbpf/getting-started', 'cbpf/concepts'],
    },
    {
      type: 'category',
      label: 'Extended BPF',
      link: {type: 'doc', id: 'ebpf/index'},
      items: [
        'ebpf/getting-started',
        'ebpf/concepts',
        {
          type: 'category',
          label: 'Object files',
          link: {type: 'doc', id: 'ebpf/object/index'},
          items: ['ebpf/object/getting-started'],
        },
        {
          type: 'category',
          label: 'Verifier',
          link: {type: 'doc', id: 'ebpf/verifier/index'},
          items: ['ebpf/verifier/getting-started', 'ebpf/verifier/ci'],
        },
      ],
    },
    {
      type: 'category',
      label: 'Seccomp',
      link: {type: 'doc', id: 'seccomp/index'},
      items: [
        'seccomp/getting-started',
        {
          type: 'category',
          label: 'Concepts',
          link: {type: 'doc', id: 'seccomp/concepts/index'},
          items: [
            'seccomp/concepts/actions',
            'seccomp/concepts/groups',
            'seccomp/concepts/arguments',
            'seccomp/concepts/architectures',
            'seccomp/concepts/layers',
            'seccomp/concepts/allow-and-deny-lists',
          ],
        },
        {
          type: 'category',
          label: 'Runtime guides',
          link: {type: 'doc', id: 'seccomp/guides/index'},
          items: ['seccomp/guides/systemd', 'seccomp/guides/docker', 'seccomp/guides/kubernetes'],
        },
        'seccomp/testing',
        {
          type: 'category',
          label: 'Maintaining policies',
          link: {type: 'doc', id: 'seccomp/maintaining/index'},
          items: [
            'seccomp/maintaining/baseline-updates',
            'seccomp/maintaining/digest-pins',
            'seccomp/maintaining/new-releases',
            'seccomp/maintaining/reviewing-changes',
          ],
        },
        {
          type: 'category',
          label: 'Reference',
          link: {type: 'doc', id: 'seccomp/reference/index'},
          items: [
            'seccomp/reference/policy-schema',
            'seccomp/reference/cli',
            'seccomp/reference/diagnostics',
            'seccomp/reference/baselines',
            'seccomp/reference/groups',
          ],
        },
      ],
    },
    {
      type: 'category',
      label: 'Tetragon',
      link: {type: 'doc', id: 'tetragon/index'},
      items: ['tetragon/getting-started'],
    },
  ],
};

export default sidebars;
