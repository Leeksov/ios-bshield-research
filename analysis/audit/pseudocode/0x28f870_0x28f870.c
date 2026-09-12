// 0x28f870 @ 0x28f870
__int64 __fastcall sub_28F870(unsigned int a1)
{
  __int64 v2; // [xsp+0h] [xbp-10h]

  v2 = sub_28F0B8(); /*0x28f884*/
  *(_DWORD *)(v2 + 28) = a1; /*0x28f890*/
  if ( dword_4572BC != 0 ) /*0x28f89c*/
  {
    sub_29E5BC(result: ~a1); /*0x28f8ac*/
    return (unsigned int)sub_29DD10(a1: v2 + 136, a2: a1, a3: (__int64)sub_28F0C4); /*0x28f8c8*/
  }
  return a1; /*0x28f8dc*/
}
