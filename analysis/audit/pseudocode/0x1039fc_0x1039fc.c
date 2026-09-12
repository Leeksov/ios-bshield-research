// 0x1039fc @ 0x1039fc
__int64 __fastcall sub_1039FC(__int64 a1, __int64 a2)
{
  char v3; // [xsp+4h] [xbp-7Ch]
  __int64 (__fastcall ***v4)(_QWORD, _BYTE *); // [xsp+10h] [xbp-70h]
  __int64 v5; // [xsp+20h] [xbp-60h]
  _BYTE v6[32]; // [xsp+28h] [xbp-58h] BYREF
  _BYTE v7[20]; // [xsp+48h] [xbp-38h] BYREF
  __int64 v8; // [xsp+68h] [xbp-18h]
  __int64 v9; // [xsp+70h] [xbp-10h]
  char v10; // [xsp+7Fh] [xbp-1h]

  v9 = a1; /*0x103a08*/
  v8 = a2; /*0x103a0c*/
  v5 = sub_B32A4(); /*0x103a14*/
  if ( (sub_B5808(a1: v5) & 1) != 0 ) /*0x103a30*/
  {
    if ( (sub_BD5C(a1: v8) & 1) != 0 ) /*0x103a80*/
    {
      v10 = 0; /*0x103a94*/
    }
    else
    {
      sub_3065C(); /*0x103aa8*/
      v4 = (__int64 (__fastcall ***)(_QWORD, _BYTE *))sub_103B68(a1: v7); /*0x103ab4*/
      sub_B113C(a1: v6, a2: v8); /*0x103ac0*/
      v3 = (**v4)(a1: v4, a2: v6); /*0x103adc*/
      sub_4D5C(a1: (__int64)v6); /*0x103ae8*/
      v6[31] = v3 & 1; /*0x103af8*/
      v10 = v3 & 1; /*0x103b08*/
      sub_103B80(a1: v7); /*0x103b10*/
    }
  }
  else
  {
    v10 = 0; /*0x103a44*/
  }
  return v10 & 1; /*0x103b5c*/
}
