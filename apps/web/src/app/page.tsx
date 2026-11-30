export default function HomePage() {
  return (
    <div className="page">
      <header className="header">
        <a className="brand" href="/" aria-label="AgentTrust home">
          AgentTrust
        </a>
      </header>
      <main className="main">
        <section className="intro" aria-labelledby="page-title">
          <p className="eyebrow">Security &amp; governance infrastructure</p>
          <h1 id="page-title">A foundation for trustworthy AI agents.</h1>
          <p className="description">
            Discover safely. Delegate confidently. Execute securely.
          </p>
        </section>
      </main>
      <footer className="footer">AgentTrust by Meta Infinium</footer>
    </div>
  );
}
