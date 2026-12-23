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
  // A static page, not a single-page app: `vite preview` answers 404 for a path that is not
  // in dist/ instead of serving index.html there. With the relative base, index.html served
  // under /crypto-lab-pake-gate/ would ask for /crypto-lab-pake-gate/assets/… and get the
  // page again instead of the script, so a checker that tries that path first saw an
  // unstyled page with no lab. The build is unchanged.
  appType: "mpa",
  build: {
    target: "es2022",
    outDir: "dist",
  },
});
