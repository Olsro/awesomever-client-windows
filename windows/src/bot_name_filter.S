/* 3280710: replace only 0x00ab9e50..0x00ab9f45, inside the existing
 * name filter. ESI is the full player-name byte string. Keep the surrounding
 * stringstream setup/cleanup and its SEH lifetime unchanged. The temporary
 * string at EBP-0x28 remains empty and is destroyed normally by the epilogue.
 * Existing game string move-assignment and destruction retain allocator/SSO ABI.
 * Relative calls/jumps keep working under ASLR; no new absolute relocations.
 */
.intel_syntax noprefix
.text
.global bot_name_filter
bot_name_filter:
    mov [ebp-0x30], esi
    mov ebx, [ebp-0x3c]
    mov esi, [ebx]
next_candidate:
    cmp esi, [ebx+4]
    jae done
    mov edi, esi
    cmp dword ptr [esi+0x14], 16
    jb compare_start
    mov edi, [esi]
compare_start:
    mov ecx, [ebp-0x30]
compare_byte:
    mov al, [edi]
    mov dl, [ecx]
    cmp al, 'a'
    jb folded_left
    cmp al, 'z'
    ja folded_left
    sub al, 32
folded_left:
    cmp dl, 'a'
    jb folded_right
    cmp dl, 'z'
    ja folded_right
    sub dl, 32
folded_right:
    cmp al, dl
    jne keep_candidate
    test al, al
    je remove_candidate
    inc edi
    inc ecx
    jmp compare_byte
keep_candidate:
    add esi, 24
    jmp next_candidate
remove_candidate:
    push 0
    push esi
    push dword ptr [ebx+4]
    lea eax, [esi+24]
    push eax
    call string_move_range
    add esp, 16
    mov ecx, [ebx+4]
    sub ecx, 24
    push 0
    push 1
    call string_destroy
    sub dword ptr [ebx+4], 24
    /* Recheck the moved candidate; erase every duplicate, including Viper. */
    jmp next_candidate
done:
    jmp filter_cleanup
    .fill 246-(.-bot_name_filter),1,0x90
