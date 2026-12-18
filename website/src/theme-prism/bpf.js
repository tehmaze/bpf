// Code colours from the README hero: warm white on near black, amber for
// what the reader acts on, greys for the rest.

/** @type {import('prism-react-renderer').PrismTheme} */
export const dark = {
  plain: {color: '#efebe3', backgroundColor: '#131618'},
  styles: [
    {types: ['comment', 'prolog', 'doctype', 'cdata'], style: {color: '#80868b', fontStyle: 'italic'}},
    {types: ['punctuation', 'operator'], style: {color: '#9aa0a6'}},
    {types: ['keyword', 'builtin', 'important', 'atrule'], style: {color: '#e8a33d'}},
    {types: ['number', 'boolean', 'constant'], style: {color: '#f0c27a'}},
    {types: ['string', 'char', 'attr-value', 'url'], style: {color: '#b5c99a'}},
    {types: ['property', 'attr-name', 'tag', 'key'], style: {color: '#e3d3b4'}},
    {types: ['function', 'class-name'], style: {color: '#efebe3', fontWeight: 'bold'}},
    {types: ['variable', 'parameter'], style: {color: '#efebe3'}},
    {types: ['inserted'], style: {color: '#b5c99a'}},
    {types: ['deleted'], style: {color: '#e07a5f'}},
  ],
};

/** @type {import('prism-react-renderer').PrismTheme} */
export const light = {
  plain: {color: '#1b1d1f', backgroundColor: '#f3efe7'},
  styles: [
    {types: ['comment', 'prolog', 'doctype', 'cdata'], style: {color: '#6b7075', fontStyle: 'italic'}},
    {types: ['punctuation', 'operator'], style: {color: '#4d5358'}},
    {types: ['keyword', 'builtin', 'important', 'atrule'], style: {color: '#94560a'}},
    {types: ['number', 'boolean', 'constant'], style: {color: '#8a4b00'}},
    {types: ['string', 'char', 'attr-value', 'url'], style: {color: '#4a6b2a'}},
    {types: ['property', 'attr-name', 'tag', 'key'], style: {color: '#6b4a1f'}},
    {types: ['function', 'class-name'], style: {color: '#1b1d1f', fontWeight: 'bold'}},
    {types: ['inserted'], style: {color: '#4a6b2a'}},
    {types: ['deleted'], style: {color: '#a33a1f'}},
  ],
};
