// Vite `?raw` imports (used to show the `.kiro/hooks/*.kiro.hook` files in the Kiro app tab).
declare module '*?raw' {
  const content: string;
  export default content;
}
