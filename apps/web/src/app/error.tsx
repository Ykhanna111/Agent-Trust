"use client";

export default function ErrorBoundary({
  retry,
}: {
  error: unknown;
  retry: () => void;
}) {
  return (
    <html lang="en">
      <body>
        <main className="main">
          <section aria-labelledby="error-title">
            <h1 id="error-title">Something went wrong</h1>
            <p className="description">
              The page could not be displayed. Please try again.
            </p>
            <button type="button" onClick={retry}>
              Try again
            </button>
          </section>
        </main>
      </body>
    </html>
  );
}
