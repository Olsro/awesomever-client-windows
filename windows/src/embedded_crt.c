/* AwesomEver module: lets the patch code, which lives inside the game executable instead of a normal plugin file, register its cleanup handlers with the game's own C runtime.
 */
/* PE composition has no second CRT startup or TLS template. Register the
 * statically linked C helpers' exit callbacks with the system C runtime.
 * Do not replace this with a no-op: gdtoa and other helpers own cleanup. */
extern int (__cdecl *av_system_atexit)(void (__cdecl *)(void)) __asm__("__imp__atexit");
int atexit(void (__cdecl *callback)(void)) { return av_system_atexit(callback); }
