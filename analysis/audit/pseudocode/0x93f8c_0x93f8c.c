// 0x93f8c @ 0x93f8c
__int64 sub_93F8C()
{
  unsigned __int8 v0; // w8
  void *v2; // [xsp+8h] [xbp-18h]

  v0 = atomic_load((unsigned __int8 *)&byte_452268); /*0x93fa0*/
  if ( (v0 & 1) == 0 && __cxa_guard_acquire(a1: (__guard *)&byte_452268) != 0 ) /*0x93fc0*/
  {
    v2 = operator new(__sz: 0x18u); /*0x93fd0*/
    sub_93F60(a1: v2); /*0x93fdc*/
    sub_9407C(); /*0x93ff4*/
    __cxa_atexit(lpfunc: (void (__fastcall *)(void *))sub_940B0, obj: &unk_452260, lpdso_handle: &dword_0); /*0x9400c*/
    __cxa_guard_release(a1: (__guard *)&byte_452268); /*0x94018*/
  }
  return sub_940DC(a1: &unk_452260); /*0x94034*/
}
