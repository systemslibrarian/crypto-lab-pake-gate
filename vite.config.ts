import { defineConfig } from "vite";
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

// Static site for GitHub Pages. Relative base so asset URLs resolve under
// https://<user>.github.io/crypto-lab-pake-gate/.
export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'pake-gate-python-kit.zip', prefix: 'pake-gate-python-kit' }),
  ],
  base: "./",
  build: {
    target: "es2022",
    outDir: "dist",
  },
});
