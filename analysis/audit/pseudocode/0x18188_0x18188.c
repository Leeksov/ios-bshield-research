// 0x18188 @ 0x18188
__int64 __fastcall sub_18188(__int64 a1, __int64 a2)
{
  __int64 v2; // x0
  __int64 v3; // x0
  __int64 v5; // [xsp+18h] [xbp-58h]
  __int64 v6; // [xsp+30h] [xbp-40h] BYREF
  _QWORD v7[2]; // [xsp+38h] [xbp-38h] BYREF
  _BYTE v8[24]; // [xsp+48h] [xbp-28h] BYREF
  __int64 v9; // [xsp+60h] [xbp-10h]
  __int64 v10; // [xsp+68h] [xbp-8h]

  v10 = a1; /*0x18194*/
  v9 = a2; /*0x18198*/
  v2 = sub_1827C(a1: a1 + 8); /*0x181a4*/
  (*(void (__fastcall **)(__int64))(*(_QWORD *)v2 + 16LL))(a1: v2); /*0x181b8*/
  v7[1] = v8; /*0x181c0*/
  v7[0] = sub_18294(a1: v8); /*0x181cc*/
  v6 = sub_182C0(a1: v8); /*0x181d8*/
  while ( (sub_182EC(a1: v7, a2: &v6) & 1) != 0 ) /*0x181f8*/
  {
    v5 = sub_18320(a1: v7); /*0x18214*/
    v3 = sub_1834C(a1: v5); /*0x1821c*/
    (*(void (__fastcall **)(__int64, __int64))(*(_QWORD *)v3 + 16LL))(a1: v3, a2: v9); /*0x1822c*/
    sub_18364(a1: v7); /*0x1823c*/
  }
  return sub_18384(a1: v8); /*0x18270*/
}
