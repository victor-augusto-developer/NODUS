import * as linux from './linux/index.js';
import * as windows from './windows/index.js';

export const platform = process.platform === 'win32' ? windows : linux;
