import { relayRecoveryHost, type HostRelayEnvironment } from './host-relay';

export default {
  fetch(request: Request, env: HostRelayEnvironment) {
    return relayRecoveryHost(request, env, '/v1/publications');
  },
};
