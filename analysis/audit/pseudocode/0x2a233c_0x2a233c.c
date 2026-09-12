// 0x2a233c @ 0x2a233c
void sub_2A233C()
{
  int v0; // [xsp+10h] [xbp-20h]

  if ( dword_457750 != 0 ) /*0x2a2394*/
  {
    sub_2A04E0(); /*0x2a23bc*/
    v0 = sub_2B0E5C(); /*0x2a23c4*/
    if ( qword_457770 != 0 && dword_457760 != v0 ) /*0x2a2474*/
    {
      if ( (*(_BYTE *)(qword_457758 + 20) & 1) != 0 ) /*0x2a24d8*/
        thread_terminate(target_act: dword_457760); /*0x2a24f0*/
      else
        pthread_cancel(a1: (pthread_t)qword_457770); /*0x2a252c*/
      dword_457760 = 0; /*0x2a2564*/
      qword_457770 = 0; /*0x2a256c*/
    }
    if ( qword_457768 != 0 && dword_457764 != v0 ) /*0x2a2668*/
    {
      if ( (*(_BYTE *)(qword_457758 + 20) & 1) != 0 ) /*0x2a26cc*/
        thread_terminate(target_act: dword_457764); /*0x2a26e4*/
      else
        pthread_cancel(a1: (pthread_t)qword_457768); /*0x2a2720*/
      dword_457764 = 0; /*0x2a2758*/
      qword_457768 = 0; /*0x2a2760*/
    }
    dword_457750 = 0; /*0x2a2798*/
  }
}
