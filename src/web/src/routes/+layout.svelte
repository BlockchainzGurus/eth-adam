<script lang="ts">
  let { children } = $props();
</script>

<main>
  {@render children()}
</main>

<style>
  :global(body) {
    font-family: system-ui, -apple-system, sans-serif;
    line-height: 1.5;
    margin: 0;
    padding: 1.5rem;
    color: #111827;
    background: #f9fafb;
  }

  main {
    max-width: 56rem;
    margin: 0 auto;
  }
</style>
