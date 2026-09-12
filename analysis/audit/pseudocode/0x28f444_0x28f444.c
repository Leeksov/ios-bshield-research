// 0x28f444 @ 0x28f444
__int64 __fastcall sub_28F444(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  unsigned int v7; // [xsp+24h] [xbp-4Ch]
  __int64 v8; // [xsp+28h] [xbp-48h]

  v8 = sub_28F0B8(a1); /*0x28f48c*/
  if ( dword_4572BC != 0 ) /*0x28f4bc*/
  {
    return *(unsigned int *)(v8 + 28); /*0x28f4f8*/
  }
  else
  {
    dword_4572BC = 1; /*0x28f51c*/
    sub_2B094C(); /*0x28f520*/
    if ( (*(_BYTE *)(v8 + 32) & 1) != 0 ) /*0x28f574*/
      nullsub_11(); /*0x28f584*/
    sub_28F7BC(a1, a2, a3, a4); /*0x28f5c8*/
    v7 = sub_28F870(a1: *(_DWORD *)(v8 + 28)); /*0x28f5f8*/
    *(_QWORD *)(v8 + 8) = sub_29DC90(); /*0x28f604*/
    return v7; /*0x28f60c*/
  }
}
