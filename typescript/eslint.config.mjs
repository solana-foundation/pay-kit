import solanaConfig from '@solana/eslint-config-solana';

export default [
  {
    ignores: [
      '**/dist/**',
      '**/node_modules/**',
      '**/*.tsbuildinfo',
      '**/__tests__/**',
      'demo/**',
      '**/*.gen.ts',
      // Codama-rendered program client — regenerated, not hand-maintained.
      '**/src/generated/**',
    ],
  },
  ...solanaConfig,
  {
    rules: {
      '@typescript-eslint/no-namespace': ['error', { allowDeclarations: true }],
    },
  },
  {
    // Client code runs in browsers (the playground), where Node's Buffer
    // global does not exist. Use @solana/kit codecs or web APIs instead.
    files: ['packages/*/src/client/**/*.ts', 'packages/mpp/src/shared/**/*.ts'],
    rules: {
      'no-restricted-globals': [
        'error',
        { name: 'Buffer', message: 'Not defined in browsers; use @solana/kit codecs or TextEncoder.' },
      ],
    },
  },
];
