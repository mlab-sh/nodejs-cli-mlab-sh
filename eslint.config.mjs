import js from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['dist/', 'node_modules/'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['test/**', 'scripts/**', 'examples/**', '*.mjs'],
    languageOptions: { globals: { process: 'readonly', console: 'readonly', Buffer: 'readonly', AbortController: 'readonly', AbortSignal: 'readonly', URL: 'readonly', Response: 'readonly', Headers: 'readonly', Blob: 'readonly', FormData: 'readonly', setTimeout: 'readonly', require: 'readonly' } },
    rules: { '@typescript-eslint/no-require-imports': 'off' },
  },
);
