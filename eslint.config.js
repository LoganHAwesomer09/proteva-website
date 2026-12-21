import js from '@eslint/js';
import globals from 'globals';
export default [
  { ignores:['node_modules/**','dist/**','test-results/**','playwright-report/**'] },
  js.configs.recommended,
  { files:['assets/*.js'], languageOptions:{globals:globals.browser} },
  // The filter uses only web-standard APIs, so it can run outside Node.
  { files:['resolver/*.js'], languageOptions:{globals:globals.serviceworker} },
  { files:['api/*.js','lib/*.js','scripts/*.mjs','tests/**','*.config.*'], languageOptions:{globals:{...globals.node,...globals.browser}} }
];
