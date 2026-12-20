// "Abort" NLR: the host refuses modules that use the wasm exceptions proposal, so there is no
// way to unwind. nlr_push (setjmp) always takes the normal path; nlr_jump (longjmp) ends the run
// with the pending exception's text. Every raised Python exception is therefore fatal.
#ifndef POC_SETJMP_H
#define POC_SETJMP_H
typedef int jmp_buf[1];
#define setjmp(b) ((void)(b), 0)
_Noreturn void longjmp(jmp_buf b, int v);
#endif
