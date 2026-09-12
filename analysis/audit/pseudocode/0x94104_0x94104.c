// 0x94104 @ 0x94104
__int64 __usercall sub_94104@<X0>(__int64 a1@<X0>, int a2@<W1>, __int64 a3@<X8>)
{
  __int64 v3; // x0
  std::runtime_error *thrown_exception; // [xsp+8h] [xbp-58h]
  __int64 v8; // [xsp+38h] [xbp-28h] BYREF
  __int64 v9; // [xsp+40h] [xbp-20h] BYREF
  int v10; // [xsp+4Ch] [xbp-14h]
  __int64 v11; // [xsp+50h] [xbp-10h]
  __int64 v12; // [xsp+58h] [xbp-8h]

  v12 = a3; /*0x9411c*/
  v11 = a1; /*0x94120*/
  v10 = a2; /*0x94128*/
  v9 = sub_941E8(); /*0x94148*/
  v8 = sub_94258(a1); /*0x9415c*/
  if ( (sub_94228(a1: &v9, a2: &v8) & 1) != 0 ) /*0x94164*/
  {
    thrown_exception = (std::runtime_error *)__cxa_allocate_exception(thrown_size: 0x10u); /*0x94174*/
    std::runtime_error::runtime_error(this: thrown_exception, a2: (const char *)&unk_40DB2B); /*0x94180*/
    j____cxa_throw( /*0x9419c*/
      thrown_exception,
      tinfo: (std::type_info *)&`typeinfo for'std::runtime_error,
      dest: (void (__cdecl *)(void *))&std::runtime_error::~runtime_error);
  }
  v3 = sub_94290(a1: &v9); /*0x941c0*/
  return sub_942BC(a1: a3, a2: v3 + 8); /*0x941dc*/
}
