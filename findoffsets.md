# ping_write

press g find ```RBX::Network::Replicator::PingItem::`RTTI Complete Object Locator'``` first xref

```asm
rdata:0000000007DCD450 const RBX::Network::Replicator::PingItem::`RTTI Complete Object Locator' dd 1
.rdata:0000000007DCD450                                         ; DATA XREF: .rdata:0000000007673768↑o
.rdata:0000000007DCD450                                         ; .rdata:0000000007DCD464↓o
.rdata:0000000007DCD450                                         ; signature
```

first .rdata xref

```asm
.rdata:0000000007673768                 dq offset const RBX::Network::Replicator::PingItem::`RTTI Complete Object Locator'
.rdata:0000000007673770 const RBX::Network::Replicator::PingItem::`vftable' dq offset sub_4DD44C0
.rdata:0000000007673770                                         ; DATA XREF: sub_4E32AD0+78↑o
.rdata:0000000007673778                 dq offset sub_4E33000
```

first dq offset sub_ under that is the ping_write

# peer_walk

string `Attempting to send a Character request without a local Player` first xref decompile

<img width="870" height="520" alt="image" src="https://github.com/user-attachments/assets/72e62025-1299-4b9e-bbf5-15f489afbdfb" />

basically look down till you see LODWORD and it'll have sub_ with one arg which is the peer walk

# getluasecurityflags

https://github.com/PaperNikky/Roblox-Offset-Guides-for-educational-purposes/blob/main/engine/getLuauSecurityFlags.md

just use this bruh

# namecall_check 

string `Script has run for over %.3f seconds and may timeout` first xref decompile

```c
    v21[1] = &v11;
    v21[2] = &v16;
    sub_20C0BF0(a1: v4, a2: 3, a3: v21, a4: v12);
  }
  v5 = a1 - 4432;
  if ( a1 == 0 )
    v5 = -400;
  if ( *(int *)(v5 + 5944) >= 3 )
    sub_4FB1290(a1: 0, a2: "Invalid Facet Access");
  sub_201A4C0(a1: v5, a2: v18);
  sub_4F99320(a1: &v17);
  if ( (double)dword_86C0BC0 <= (v17 - v18[0]) * 1000.0 )
  {
    sub_4FB41D0(Src, Format: "Script has run for over %.3f seconds and may timeout");
    v19 = 0;
    v24 = nullptr;
  ```

  first sub_ above invalid facet access, click once on that sub_ and press x, from there go to fifth xref and scroll to the very bottom

  ```c
              v52 = 0;
            v51 = sub_2109300;
            v53 = (unsigned __int64)&off_755A3A8 & 0xFFFFFFFFFFFFFFF9uLL | 2;
            sub_4995550(a1: v33, a2: &v51, a3: 1);
          }
          if ( (_InterlockedExchangeAdd64((volatile signed __int64 *)(a1 + 72), 0x100u) & 0x3FFFF) == 0 )
          {
            v55 = 0;
            v54 = sub_2109200; // <-- namecall_check 
            v56 = (unsigned __int64)&off_755A3A8 & 0xFFFFFFFFFFFFFFF9uLL | 2;
            sub_4995550(a1: v33, a2: &v54, a3: 1);
          }
          if ( *((_QWORD *)&v33 + 1) != 0 )
            std::_Ref_count_base::_Decref(this: *((std::_Ref_count_base **)&v33 + 1));
        }
      }
      if ( (v57 & 1) != 0 )
      {
        v20 = (volatile signed __int64 *)(v57 & 0xFFFFFFFFFFFFFFFEuLL);
        if ( *(_QWORD *)(v57 & 0xFFFFFFFFFFFFFFFEuLL) != 3 || _InterlockedCompareExchange64(v20, 1, 3) != 3 )
          sub_9A70(a1: v20);
      }
      sub_394EA00(a1: (volatile signed __int64 *)(a1 + 8));
      v57 = (a1 + 8) | 1;
      v21 = sub_8BE0();
      result = sub_1288D50(a1: a1 + 16, a2: &v57, a3: v21 + 100000);
    }
    while ( *(_BYTE *)(a1 + 24) == 0 );
  }
  if ( (v57 & 1) != 0 )
  {
    v22 = (volatile signed __int64 *)(v57 & 0xFFFFFFFFFFFFFFFEuLL);
    if ( *(_QWORD *)(v57 & 0xFFFFFFFFFFFFFFFEuLL) != 3 )
      return sub_9A70(a1: v22);
    result = _InterlockedCompareExchange64(v22, 1, 3);
    if ( result != 3 )
      return sub_9A70(a1: v22);
  }
  return result;
```

basically its above 0xFFFFFFFFFFFFFFF9uLL | 2 and below v__ = 0


# sc_vtable_ref

basically, what you need to do is press g and find ```RBX::ScriptContext::`vftable'``` but it doesnt stop there,

<img width="370" height="144" alt="image" src="https://github.com/user-attachments/assets/0629a2c4-c8ca-467d-9a7f-50b1032e08a0" />

as you can see there's three of em, to find the thing that we need you need to inspect each one

```asm
.rdata:0000000007568118                 dq offset sub_201AC60
.rdata:0000000007568120                 dq offset sub_201AC00
.rdata:0000000007568128                 dq offset const RBX::ScriptContext::`RTTI Complete Object Locator'
.rdata:0000000007568130 const RBX::ScriptContext::`vftable' dq offset sub_2016880
.rdata:0000000007568130                                         ; DATA XREF: Concurrency::details::ScheduleGroupBase::StealUnrealizedChore(void)+B2↑o
.rdata:0000000007568130                                         ; sub_2016880+F↑o
```

the correct one will have two sub_ above  dq offset const RBX::ScriptContext::`RTTI Complete Object Locator'

and in the correct one you have to take the dq offset sub_

```asm
.rdata:0000000007568130 const RBX::ScriptContext::`vftable' dq offset sub_2016880
```

so take sub_2016880 

wrong one will look like this

```asm
.rdata:0000000007568380                 dq offset _guard_check_icall_nop
.rdata:0000000007568388                 dq offset _guard_check_icall_nop
.rdata:0000000007568390                 dq offset const RBX::ScriptContext::`RTTI Complete Object Locator'
.rdata:0000000007568398 const RBX::ScriptContext::`vftable' dq offset sub_2017130
.rdata:0000000007568398                                         ; DATA XREF: Concurren
```

or like this

```c
.rdata:00000000075683D8                 dq offset sub_752740
.rdata:00000000075683E0                 dq offset UserMathErrorFunction
.rdata:00000000075683E8                 dq offset const RBX::ScriptContext::`RTTI Complete Object Locator'
.rdata:00000000075683F0 const RBX::ScriptContext::`vftable' dq offset _guard_check_icall_nop
.rdata:00000000075683F0                                         ; DATA XREF: Concurrency::details::ScheduleGroupBase::StealUnrealizedChore(void)+BC↑o
.rdata:00000000075683F0                                         ; sub_2016880+19↑o
```

but only the first one that i showed is correct

# dm_parent_func

string `[FLog::OnScreenKeyboardController] Not opening on screen keyboard for input type {}` first xref and scroll to the very top

```c
 char v42[16]; // [rsp+F0h] [rbp-10h] BYREF
  __m128i v43; // [rsp+100h] [rbp+0h] BYREF

  v3 = a1;
  v36 = a2;
  v4 = 0;
  v5 = *a2;
  if ( *a2 == 0 )
    goto LABEL_22;
  v6 = *(_QWORD *)(v5 + 96);
  if ( v6 != 0 )
  {
    a1 = *(_QWORD *)(v6 + 96);
    if ( a1 == 0 )
      goto LABEL_6;
    v5 = sub_7CCF60(a1);
  }
  v6 = v5;
LABEL_6:
  if ( v6 != 0 )
  {
    v7 = *(_QWORD *)(v6 + 24);
    v8 = sub_3358420(a1);
    v9 = 0;
    if ( *(unsigned __int16 *)(v7 + 448) - (unsigned int)*(unsigned __int16 *)(v8 + 448) <= *(unsigned __int16 *)(v8 + 450) )
      v9 = v6;
    if ( v9 != 0 )
    {
      v10 = (_QWORD *)sub_7CE990();
      v11 = *v10;
      if ( *v10 != 0 )
      {
```

its literally the first rva in that function so

# peer_set_func

string `isGDKEnabled` first xref decompile, scroll down till you see like 

```c
  v369 = v158 / 96.0;
  v370 = sub_34A2460(hWnd: v100);
  if ( (unsigned __int8)Concurrency::details::ScheduleGroupBase::StealUnrealizedChore(this: (Concurrency::details::ScheduleGroupBase *)v5) != 0 )
  {
    v384[0] = 0;
    v384[2] = 0;
    v385 = 15;
    sub_76DB80(a1: v384, Src: "rloc", Size: 4u);
```

both string and 96.0 are anchors, from there look up 

```c
      v157 = (_QWORD *)*v157;
    sub_76DB80(a1: Src, Src: v157, Size: (size_t)v5[60]);
  }
  sub_7A82E0(a1: &v362);
  sub_7AEEA0(a1: &v362, a2: 0, a3: 0);
  if ( !v142 )
  {
    v214 = 2;
    sub_7AE1F0(a1: &v362, a2: v346, a3: &v214);
    v215 = 3;
    sub_7AE1F0(a1: &v362, a2: v348, a3: &v215);
  }
  sub_58A41D0(a1: v321);
  if ( v323 != 0 && v322 == 46 )
  {
    v216 = 5;
    sub_7AE1F0(a1: &v362, a2: v349, a3: &v216);
  }
  if ( v140 != 0 )
  {
    v217 = 0;
    sub_7AE1F0(a1: &v362, a2: v350, a3: &v217);
  }
  if ( v141 != 0 )
  {
    LODWORD(hwnd) = 1;
    sub_7AE1F0(a1: &v362, a2: v345, a3: &hwnd);
  }
  v364 = 1;
  v368 = v100;
  sub_34A1C60(hWnd: v100);
  v369 = v158 / 96.0;
  v370 = sub_34A2460(hWnd: v100);
  if ( (unsigned __int8)Concurrency::details::ScheduleGroupBase::StealUnrealizedChore(this: (Concurrency::details::ScheduleGroupBase *)v5) != 0 )
  {
    v384[0] = 0;
    v384[2] = 0;
    v385 = 15;
    sub_76DB80(a1: v384, Src: "rloc", Size: 4u);
```

theres like three if statements in which sub_7AE1F0 is repeated a lot of times, that sub IS the peer_set_func

and fake_dm and real_dm are just datamodel you can find it anywhere or 

https://github.com/PaperNikky/Roblox-Offset-Guides-for-educational-purposes/blob/main/engine/DataModel.md
