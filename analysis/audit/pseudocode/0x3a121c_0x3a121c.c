// 0x3a121c @ 0x3a121c
std::string::value_type *__fastcall sub_3A121C(__int64 a1, std::string::value_type *a2, __int64 a3)
{
  __int64 v3; // x0
  __int64 v4; // x0
  __int64 v5; // x0
  __int64 v6; // x0
  __int64 v7; // x0
  __int64 v8; // x0
  unsigned int v10; // [xsp+Ch] [xbp-94h]
  __int64 v11; // [xsp+10h] [xbp-90h]
  std::string *v13; // [xsp+28h] [xbp-78h]
  std::string *v14; // [xsp+30h] [xbp-70h]
  std::string *v15; // [xsp+38h] [xbp-68h]
  std::string *v16; // [xsp+40h] [xbp-60h]
  std::string *v17; // [xsp+48h] [xbp-58h]
  std::string *v18; // [xsp+50h] [xbp-50h]
  unsigned int v19; // [xsp+5Ch] [xbp-44h] BYREF
  __int64 v20; // [xsp+60h] [xbp-40h]
  __int64 v21; // [xsp+68h] [xbp-38h]
  std::string::value_type *v22[3]; // [xsp+70h] [xbp-30h] BYREF
  __int64 v23; // [xsp+88h] [xbp-18h]
  __int64 v24; // [xsp+90h] [xbp-10h]
  __int64 v25; // [xsp+98h] [xbp-8h]

  v22[1] = (std::string::value_type *)a1; /*0x3a1228*/
  v22[0] = a2; /*0x3a122c*/
  v21 = a3; /*0x3a1230*/
  v20 = sub_BF40C(); /*0x3a1240*/
  while ( 2 ) /*0x3a1254*/
  {
    if ( (sub_32D400(a1: v21, a2: v22) & 1) != 0 ) /*0x3a1254*/
      return v22[0]; /*0x3a1254*/
    v22[0] = (std::string::value_type *)sub_32D434(a1: v22[0], a2: &v19, a3: 0); /*0x3a126c*/
    if ( v22[0] == nullptr ) /*0x3a1274*/
      goto LABEL_66; /*0x3a1274*/
    switch ( v19 >> 3 ) /*0x3a12b0*/
    {
      case 1u: /*0x3a12b0*/
        if ( (unsigned __int8)v19 != 10 ) /*0x3a12c0*/
          goto LABEL_57; /*0x3a12c0*/
        v18 = (std::string *)sub_3A17B8(a1); /*0x3a12d0*/
        v22[0] = (std::string::value_type *)sub_3CECDC(this: v18, __s: v22[0], a3: v21); /*0x3a12e4*/
        if ( v22[0] != nullptr ) /*0x3a12ec*/
          continue; /*0x3a12ec*/
        goto LABEL_66; /*0x3a12ec*/
      case 2u: /*0x3a12b0*/
        if ( (unsigned __int8)v19 != 18 ) /*0x3a1310*/
          goto LABEL_57; /*0x3a1310*/
        v17 = (std::string *)sub_3A1808(a1); /*0x3a1320*/
        v22[0] = (std::string::value_type *)sub_3CECDC(this: v17, __s: v22[0], a3: v21); /*0x3a1334*/
        if ( v22[0] != nullptr ) /*0x3a133c*/
          continue; /*0x3a133c*/
        goto LABEL_66; /*0x3a133c*/
      case 3u: /*0x3a12b0*/
        if ( (unsigned __int8)v19 == 26 ) /*0x3a1360*/
        {
          v3 = sub_3A1858(a1); /*0x3a136c*/
          v22[0] = (std::string::value_type *)sub_3CEE14(a1: v3, a2: v22[0], a3: v21); /*0x3a137c*/
          if ( v22[0] == nullptr ) /*0x3a1384*/
            goto LABEL_66; /*0x3a1384*/
        }
        else
        {
          if ( (unsigned __int8)v19 != 24 ) /*0x3a13a0*/
            goto LABEL_57; /*0x3a13a0*/
          v4 = sub_32D85C(a1: v22); /*0x3a13ac*/
          sub_10212C(a1, a2: v4); /*0x3a13bc*/
          if ( v22[0] == nullptr ) /*0x3a13c4*/
            goto LABEL_66; /*0x3a13c4*/
        }
        continue; /*0x3a1384*/
      case 4u: /*0x3a12b0*/
        if ( (unsigned __int8)v19 == 34 ) /*0x3a13ec*/
        {
          v5 = sub_3A1870(a1); /*0x3a13f8*/
          v22[0] = (std::string::value_type *)sub_3CEE14(a1: v5, a2: v22[0], a3: v21); /*0x3a1408*/
          if ( v22[0] == nullptr ) /*0x3a1410*/
            goto LABEL_66; /*0x3a1410*/
        }
        else
        {
          if ( (unsigned __int8)v19 != 32 ) /*0x3a142c*/
            goto LABEL_57; /*0x3a142c*/
          v6 = sub_32D85C(a1: v22); /*0x3a1438*/
          sub_1020F8(a1, a2: v6); /*0x3a1448*/
          if ( v22[0] == nullptr ) /*0x3a1450*/
            goto LABEL_66; /*0x3a1450*/
        }
        continue; /*0x3a1410*/
      case 5u: /*0x3a12b0*/
        if ( (unsigned __int8)v19 != 40 ) /*0x3a1478*/
          goto LABEL_57; /*0x3a1478*/
        *(_QWORD *)(a1 + 136) = sub_32D85C(a1: v22); /*0x3a148c*/
        if ( v22[0] != nullptr ) /*0x3a1494*/
          continue; /*0x3a1494*/
        goto LABEL_66; /*0x3a1494*/
      case 6u: /*0x3a12b0*/
        if ( (unsigned __int8)v19 != 50 ) /*0x3a14b8*/
          goto LABEL_57; /*0x3a14b8*/
        v16 = (std::string *)sub_3A1888(a1); /*0x3a14c8*/
        v22[0] = (std::string::value_type *)sub_3CECDC(this: v16, __s: v22[0], a3: v21); /*0x3a14dc*/
        if ( (sub_32D8E4(a1: v16, a2: 0) & 1) != 0 && v22[0] != nullptr ) /*0x3a14fc*/
          continue; /*0x3a14fc*/
        goto LABEL_66; /*0x3a14fc*/
      case 7u: /*0x3a12b0*/
        if ( (unsigned __int8)v19 != 58 ) /*0x3a1520*/
          goto LABEL_57; /*0x3a1520*/
        v15 = (std::string *)sub_3A18D8(a1); /*0x3a1530*/
        v22[0] = (std::string::value_type *)sub_3CECDC(this: v15, __s: v22[0], a3: v21); /*0x3a1544*/
        if ( (sub_32D8E4(a1: v15, a2: 0) & 1) != 0 && v22[0] != nullptr ) /*0x3a1564*/
          continue; /*0x3a1564*/
        goto LABEL_66; /*0x3a1564*/
      case 8u: /*0x3a12b0*/
        if ( (unsigned __int8)v19 != 66 ) /*0x3a1588*/
          goto LABEL_57; /*0x3a1588*/
        v14 = (std::string *)sub_3A1928(a1); /*0x3a1598*/
        v22[0] = (std::string::value_type *)sub_3CECDC(this: v14, __s: v22[0], a3: v21); /*0x3a15ac*/
        if ( (sub_32D8E4(a1: v14, a2: 0) & 1) != 0 && v22[0] != nullptr ) /*0x3a15cc*/
          continue; /*0x3a15cc*/
        goto LABEL_66; /*0x3a15cc*/
      case 9u: /*0x3a12b0*/
        if ( (unsigned __int8)v19 != 74 ) /*0x3a15f0*/
          goto LABEL_57; /*0x3a15f0*/
        v13 = (std::string *)sub_3A1978(a1); /*0x3a1600*/
        v22[0] = (std::string::value_type *)sub_3CECDC(this: v13, __s: v22[0], a3: v21); /*0x3a1614*/
        if ( (sub_32D8E4(a1: v13, a2: 0) & 1) != 0 && v22[0] != nullptr ) /*0x3a1634*/
          continue; /*0x3a1634*/
        goto LABEL_66; /*0x3a1634*/
      case 0xAu: /*0x3a12b0*/
        if ( (unsigned __int8)v19 == 82 ) /*0x3a1658*/
        {
          v7 = sub_3A19C8(a1); /*0x3a1664*/
          v22[0] = (std::string::value_type *)sub_3CEE14(a1: v7, a2: v22[0], a3: v21); /*0x3a1674*/
          if ( v22[0] == nullptr ) /*0x3a167c*/
            goto LABEL_66; /*0x3a167c*/
          continue; /*0x3a167c*/
        }
        if ( (unsigned __int8)v19 == 80 ) /*0x3a1698*/
        {
          v8 = sub_32D85C(a1: v22); /*0x3a16a4*/
          sub_3A19E0(a1, a2: v8); /*0x3a16b4*/
          if ( v22[0] == nullptr ) /*0x3a16bc*/
            goto LABEL_66; /*0x3a16bc*/
          continue; /*0x3a16bc*/
        }
LABEL_57:
        if ( (v19 & 7) != 4 && v19 != 0 ) /*0x3a16f4*/
        {
          v10 = v19; /*0x3a1714*/
          v22[2] = (std::string::value_type *)(a1 + 8); /*0x3a171c*/
          v11 = a1 + 8; /*0x3a1724*/
          v24 = a1 + 8; /*0x3a1728*/
          v25 = a1 + 8; /*0x3a1730*/
          if ( (*(_QWORD *)(a1 + 8) & 1) == 1 ) /*0x3a1744*/
            v23 = sub_334E54(a1: v11) + 8; /*0x3a1758*/
          else
            v23 = sub_334E70(a1: v11); /*0x3a1768*/
          v22[0] = (std::string::value_type *)sub_3CEE24(a1: v10, a2: v23, a3: v22[0], a4: v21); /*0x3a1784*/
          if ( v22[0] == nullptr ) /*0x3a178c*/
          {
LABEL_66:
            v22[0] = nullptr; /*0x3a17b0*/
            return v22[0]; /*0x3a17b4*/
          }
          continue; /*0x3a178c*/
        }
        sub_32D9C0(a1: v21, a2: v19); /*0x3a1704*/
        return v22[0]; /*0x3a17ac*/
      default:
        goto LABEL_57;
    }
  }
}
