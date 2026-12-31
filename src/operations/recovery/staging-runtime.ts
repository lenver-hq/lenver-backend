// A detached runtime must never outlive the process refreshing its evidence.
process.once('disconnect', () => process.kill(process.pid, 'SIGTERM'));
import '../../main';
