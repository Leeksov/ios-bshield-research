// 0x52a8 @ 0x52a8
void __cdecl +[ShieldLoader initShield](id a1, SEL a2)
{
  __int64 v2; // x0
  __int64 v3; // x0
  _QWORD *v4; // x0
  _BYTE v5[16]; // [xsp+8h] [xbp-68h] BYREF
  _BYTE v6[40]; // [xsp+18h] [xbp-58h] BYREF
  _QWORD v7[2]; // [xsp+40h] [xbp-30h] BYREF
  _QWORD v8[4]; // [xsp+50h] [xbp-20h] BYREF

  v8[3] = a1; /*0x52b4*/
  v8[2] = a2; /*0x52b8*/
  v2 = sub_B32A4(); /*0x52bc*/
  v3 = sub_B43B4(a1: v2); /*0x52c0*/
  v4 = sub_5394(a1: v8, a2: v3); /*0x52c8*/
  sub_53CC(a1: v7, a2: v4); /*0x52d0*/
  sub_5404(); /*0x52e4*/
  sub_180C0(a1: v6, a2: v5); /*0x52f0*/
  sub_5438(a1: v5); /*0x52fc*/
  sub_18188(a1: v6, a2: v8); /*0x5308*/
  sub_1812C(a1: v6); /*0x5314*/
  sub_5464(a1: v7); /*0x531c*/
  sub_5490(a1: v8); /*0x5324*/
}
