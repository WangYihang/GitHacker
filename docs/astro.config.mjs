import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  site: 'https://githacker.overflow.host',
  vite: {
    plugins: [tailwindcss()],
  },
});
