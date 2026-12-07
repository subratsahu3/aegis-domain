import { buildApp } from './app.js';

async function main(): Promise<void> {
  const { app, config } = await buildApp();

  const shutdown = async (signal: string) => {
    app.log.info(`Received ${signal}, shutting down cleanly...`);
    await app.close();
    process.exit(0);
  };

  process.on('SIGINT', () => {
    void shutdown('SIGINT');
  });
  process.on('SIGTERM', () => {
    void shutdown('SIGTERM');
  });

  await app.listen({ host: config.host, port: config.port });
  console.log(
    `AegisDomain listening on http://${config.host}:${config.port} (base zone: ${config.baseZone})`
  );
}

main().catch((err) => {
  console.error('Failed to start AegisDomain server:', err);
  process.exit(1);
});
