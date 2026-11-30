"use client";

export default function GlobalError({
  retry,
}: {
  error: unknown;
  retry: () => void;
}) {
  return (
    <html lang="en">
      <body>
        <main
          style={{
            fontFamily: "system-ui, sans-serif",
            margin: "10vh auto",
            maxWidth: "44rem",
            padding: "2rem",
          }}
        >
          <h1>Something went wrong</h1>
          <p>The page could not be displayed. Please try again.</p>
          <button type="button" onClick={retry}>
            Try again
          </button>
        </main>
      </body>
    </html>
  );
}
