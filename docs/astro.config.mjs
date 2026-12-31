import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  site: 'https://githacker.overflow.host',
  // 默认的 'jsx' 会删掉换行处文字和链接、代码之间的空格
  compressHTML: true,
  vite: {
    plugins: [tailwindcss()],
  },
});
