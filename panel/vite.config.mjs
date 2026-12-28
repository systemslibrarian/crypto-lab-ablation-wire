import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

// Everything goes to panel/dist in the layout of the published site:
//   challenge/   the panel, imported by web/index.html after the WebAssembly module
//   pyodide/     Python for the browser, from the pinned npm package
//   ablation-wire-python-kit.zip
// .github/build-panel.sh copies it into web/.
export default defineConfig({
  base: './',
  worker: { format: 'es' },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'ablation-wire-python-kit.zip', prefix: 'ablation-wire-python-kit' }),
  ],
  build: {
    target: 'es2022',
    lib: {
      entry: 'src/student-challenge.ts',
      formats: ['es'],
      fileName: () => 'challenge/panel.js',
      cssFileName: 'challenge/panel',
    },
    rollupOptions: { output: { chunkFileNames: 'challenge/[name].js' } },
  },
  test: { include: ['src/**/*.test.ts'] },
});
