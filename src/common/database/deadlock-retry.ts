const MAX_ATTEMPTS = 3;

export async function retryDeadlockedOperation<T>(
  operation: (stopRetrying: () => void) => Promise<T>,
): Promise<T> {
  for (let attempt = 0; ; attempt += 1) {
    let retryAllowed = true;
    try {
      return await operation(() => {
        retryAllowed = false;
      });
    } catch (error) {
      const code =
        typeof error === 'object' && error !== null && 'code' in error
          ? error.code
          : undefined;
      if (!retryAllowed || code !== '40P01' || attempt + 1 >= MAX_ATTEMPTS)
        throw error;
      await new Promise((resolve) => setTimeout(resolve, 25 * (attempt + 1)));
    }
  }
}
