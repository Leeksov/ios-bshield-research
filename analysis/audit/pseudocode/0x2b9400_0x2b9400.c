// 0x2b9400 @ 0x2b9400
void __usercall sub_2B9400(__int64 a1@<X0>, __int64 a2@<X1>, __int64 a3@<X2>, __int64 a4@<X3>, __int64 a5@<X8>)
{
  unsigned int *v5; // x0
  __int64 v6; // x0
  unsigned int v7; // [xsp+20h] [xbp-170h]
  NSData *v8; // [xsp+28h] [xbp-168h]
  __int64 v9; // [xsp+38h] [xbp-158h]
  __int64 v11[3]; // [xsp+C0h] [xbp-D0h] BYREF
  int v12; // [xsp+D8h] [xbp-B8h]
  char v13; // [xsp+DFh] [xbp-B1h]
  id v14; // [xsp+E0h] [xbp-B0h] BYREF
  id v15; // [xsp+E8h] [xbp-A8h] BYREF
  id v16; // [xsp+F0h] [xbp-A0h] BYREF
  id v17; // [xsp+F8h] [xbp-98h] BYREF
  id v18; // [xsp+100h] [xbp-90h] BYREF
  id location; // [xsp+108h] [xbp-88h] BYREF
  id v20; // [xsp+110h] [xbp-80h] BYREF
  char v21; // [xsp+11Fh] [xbp-71h] BYREF
  id v22; // [xsp+120h] [xbp-70h] BYREF
  id v23; // [xsp+128h] [xbp-68h] BYREF
  id v24; // [xsp+130h] [xbp-60h] BYREF
  id v25; // [xsp+148h] [xbp-48h] BYREF
  id v26; // [xsp+150h] [xbp-40h] BYREF
  __int64 v27; // [xsp+158h] [xbp-38h]
  __int64 v28; // [xsp+160h] [xbp-30h]
  __int64 v29; // [xsp+168h] [xbp-28h]
  __int64 v30; // [xsp+170h] [xbp-20h]
  __int64 v31; // [xsp+178h] [xbp-18h]

  v31 = a5; /*0x2b9414*/
  v30 = a1; /*0x2b9418*/
  v29 = a2; /*0x2b941c*/
  v28 = a3; /*0x2b9420*/
  v27 = a4; /*0x2b9424*/
  *(_BYTE *)(sub_B32A4() + 114) = 1; /*0x2b9430*/
  v26 = objc_retainAutoreleasedReturnValue(+[NSString stringWithUTF8String:](&OBJC_CLASS___NSString, "stringWithUTF8String:", sub_BB24(a1: v30))); /*0x2b9470*/
  v25 = objc_retainAutoreleasedReturnValue(+[NSString stringWithUTF8String:](&OBJC_CLASS___NSString, "stringWithUTF8String:", sub_BB24(a1: v28))); /*0x2b94ac*/
  v24 = objc_retainAutoreleasedReturnValue(+[NSURL URLWithString:](&OBJC_CLASS___NSURL, "URLWithString:", v26)); /*0x2b94dc*/
  v23 = objc_msgSend( /*0x2b951c*/
          objc_alloc((Class)&OBJC_CLASS___NSMutableURLRequest),
          "initWithURL:cachePolicy:timeoutInterval:",
          v24,
          0,
          10.0);
  v22 = objc_retainAutoreleasedReturnValue(+[NSString stringWithUTF8String:](&OBJC_CLASS___NSString, "stringWithUTF8String:", sub_2B99C8(a1: &v21))); /*0x2b9564*/
  v20 = objc_retainAutoreleasedReturnValue(+[NSString stringWithUTF8String:](&OBJC_CLASS___NSString, "stringWithUTF8String:", sub_BB24(a1: v27))); /*0x2b95a4*/
  objc_msgSend(v23, "setValue:forHTTPHeaderField:", v20, v22); /*0x2b95bc*/
  objc_msgSend(v23, "setHTTPMethod:", v25); /*0x2b95d4*/
  if ( (sub_BD5C(a1: v29) & 1) == 0 ) /*0x2b95e4*/
  {
    v9 = sub_2B9A4C(a1: v29); /*0x2b9600*/
    location = objc_retainAutoreleasedReturnValue(+[NSData dataWithBytes:length:](&OBJC_CLASS___NSData, "dataWithBytes:length:", v9, sub_4DCC(a1: v29))); /*0x2b9640*/
    objc_msgSend(v23, "setHTTPBody:", location); /*0x2b9654*/
    objc_storeStrong(&location, obj: nullptr); /*0x2b9664*/
  }
  v18 = nullptr; /*0x2b96e8*/
  v17 = nullptr; /*0x2b96ec*/
  v15 = nullptr; /*0x2b9704*/
  v14 = nullptr; /*0x2b9710*/
  v8 = objc_retainAutoreleasedReturnValue( /*0x2b9734*/
         +[NSURLConnection sendSynchronousRequest:returningResponse:error:](
           &OBJC_CLASS___NSURLConnection,
           "sendSynchronousRequest:returningResponse:error:",
           v23,
           &v15,
           &v14));
  objc_storeStrong(location: &v18, obj: v15); /*0x2b9740*/
  objc_storeStrong(location: &v17, obj: v14); /*0x2b974c*/
  v16 = v8; /*0x2b9758*/
  v13 = 0; /*0x2b9768*/
  sub_D1638(); /*0x2b976c*/
  if ( v18 != nullptr ) /*0x2b9778*/
  {
    v7 = (unsigned int)objc_msgSend(v18, "statusCode"); /*0x2b97cc*/
    *(_DWORD *)sub_EDA54(a1: a5) = v7; /*0x2b97e8*/
    v5 = (unsigned int *)sub_EDA54(a1: a5); /*0x2b97ec*/
    if ( (sub_2B93BC(a1: *v5) & 1) != 0 ) /*0x2b97f8*/
    {
      sub_2CE00(a1: v11, obj: v16); /*0x2b9840*/
      v6 = sub_EDA54(a1: a5); /*0x2b984c*/
      sub_B39D8(a1: v6 + 8); /*0x2b985c*/
      sub_4D5C(a1: (__int64)v11); /*0x2b9864*/
      *(_BYTE *)(sub_B32A4() + 114) = 0; /*0x2b9878*/
    }
    v13 = 1; /*0x2b980c*/
    v12 = 1; /*0x2b9814*/
  }
  else
  {
    v13 = 1; /*0x2b978c*/
    v12 = 1; /*0x2b9794*/
  }
  objc_storeStrong(location: &v16, obj: nullptr); /*0x2b98bc*/
  objc_storeStrong(location: &v17, obj: nullptr); /*0x2b98c8*/
  objc_storeStrong(location: &v18, obj: nullptr); /*0x2b98d4*/
  objc_storeStrong(location: &v20, obj: nullptr); /*0x2b98e0*/
  objc_storeStrong(location: &v22, obj: nullptr); /*0x2b98ec*/
  objc_storeStrong(location: &v23, obj: nullptr); /*0x2b98f8*/
  objc_storeStrong(location: &v24, obj: nullptr); /*0x2b9904*/
  objc_storeStrong(location: &v25, obj: nullptr); /*0x2b9910*/
  objc_storeStrong(location: &v26, obj: nullptr); /*0x2b991c*/
}
