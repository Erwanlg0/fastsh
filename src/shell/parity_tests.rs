//! Scripts and what the Bash of Git for Windows answers to them.

use super::run_command;
use std::fs;

/// Runs each script in an empty folder of its own and compares its output and exit code.
async fn check(topic: &str, cases: &[(&str, &str, i32)]) {
    for (i, (script, stdout, code)) in cases.iter().enumerate() {
        let name = format!("fastsh_parity_{topic}_{i}_{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ran = run_command(script, dir.to_str(), None).await.unwrap();
        assert_eq!((ran.stdout.as_str(), ran.exit_code), (*stdout, *code), "{script}\n{}", ran.stderr);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[tokio::test]
async fn errexit_match_bash() {
    let cases = [
        (
            r#"set -e; f() { false; echo in; }; if f; then echo then; fi; f || echo or; echo end; f; echo no"#,
            r#"in
then
in
end
"#,
            1,
        ),
        (
            r#"set -e; ! true; echo a; false && true; echo b; (false; echo no) || echo c; { false; echo d; } || true; x=$(false; echo e); echo "[$x]""#,
            r#"a
b
no
d
[e]
"#,
            0,
        ),
        (
            r#"set -e; false | true; echo a; while false; do :; done; echo b; [ a = b ] && echo no; echo c; true | false; echo no"#,
            r#"a
b
c
"#,
            1,
        ),
        (
            r#"trap 'echo "err $?"' ERR; false; f() { false; true; }; f; (exit 3); if false; then :; fi; false || true; echo end"#,
            r#"err 1
err 3
end
"#,
            0,
        ),
        (
            r#"set -E; trap 'echo "err $?"' ERR; f() { false; true; }; f; echo end"#,
            r#"err 1
end
"#,
            0,
        ),
        (
            r#"trap 'echo "bye $?"' EXIT; f() { return 300; }; f; echo $?; (exit 257); echo $?; exit 7"#,
            r#"44
1
bye 7
"#,
            7,
        ),
        (
            r#"false; for i in 1 2; do echo $?; done; false; for i in; do :; done; echo $?; false; for i in $(echo a; false); do echo $?; done"#,
            r#"1
0
0
1
"#,
            0,
        ),
    ];
    check("errexit", &cases).await;
}

#[tokio::test]
async fn arithmetic_match_bash() {
    let cases = [
        (
            r#"a=(3 5 7); i=1; echo $((a[i] + a[i+1])) $((a[i]++)) ${a[1]}; ((a[2]+=10)); echo ${a[2]}"#,
            r#"12 5 6
17
"#,
            0,
        ),
        (
            r#"declare -A m=([k]=4); ((m[k]*=3)); echo ${m[k]} $((m[none]+1)); x=y; y=z; z=8; echo $((x+1))"#,
            r#"12 1
9
"#,
            0,
        ),
        (
            r#"echo $((2#1011)) $((16#ff)) $((64#_)) $((010)) $((0x1F)) $((1 ? 2 : 3)) $((-7/2)) $((-7%3)) $((2**10))"#,
            r#"11 255 63 8 31 2 -3 -1 1024
"#,
            0,
        ),
        (
            r#"rows=2; cols=3; declare -a g; for ((r=0;r<rows;r++)); do for ((c=0;c<cols;c++)); do g[r * cols + c]=$((r*c)); done; done; echo "${g[@]}""#,
            r#"0 0 0 0 1 2
"#,
            0,
        ),
        (
            r#"(x=$((10/0)); echo no) 2>/dev/null; echo $?; y=$(echo $((1/0)); echo no) 2>/dev/null; echo "$? [$y]"; { echo $((1/0)); echo no; } 2>/dev/null | cat; ((1/0)) 2>/dev/null; echo $?; let "n = 5 > 3"; echo $n; echo $(( "4" + 1 ))"#,
            r#"1
1 []
1
1
5
"#,
            0,
        ),
    ];
    check("arithmetic", &cases).await;
}

#[tokio::test]
async fn loops_match_bash() {
    let cases = [
        (
            r#"for x in 1; do false; break; done; echo $?; for x in 1 2; do false; continue; done; echo $?; i=0; while true; do i=$((i+1)); [ $i = 3 ] && break; false; done; echo "$i $?"; until false; do false || break; done; echo $?"#,
            r#"0
0
3 0
0
"#,
            0,
        ),
        (
            r#"for x in 1 2; do for y in 1; do false; break 2; done; done; echo "$x $?"; for x in 1 2; do for y in 1; do false; continue 2; done; done; echo "$x $?"; for x in 1 2; do break 9; done; echo "$x $?""#,
            r#"1 0
2 0
1 0
"#,
            0,
        ),
        (
            r#"i=0; while i=$((i+1)); [ $i -lt 3 ] || break; do echo $i; done; echo "$i $?"; n=0; while n=$((n+1)); [ $n = 2 ] && continue; [ $n -lt 4 ]; do echo n$n; done; while break; do echo no; done; echo $?"#,
            r#"1
2
3 0
n1
n3
0
"#,
            0,
        ),
        (
            r#"break; echo "a $?"; if true; then continue; fi; echo b; f() { false; break; echo "in $?"; }; for x in 1 2; do f; (break; echo sub); echo $x; done; for x in 1 2; do echo | { break; echo pipe; }; done"#,
            r#"a 0
b
in 0
sub
1
in 0
sub
2
pipe
pipe
"#,
            0,
        ),
        (
            r#"printf '1\n2\n3\n' | while read x; do [ $x = 2 ] && break; false; done; echo $?; set -e; for x in 1 2; do [ $x = 3 ] || continue; done; echo on; while read x || break; do echo $x; done <<<"l"; echo end"#,
            r#"0
on
l
end
"#,
            0,
        ),
        (
            r#"false || return 3 2>/dev/null; echo "a $?"; echo 'echo s; return 4; echo no' >s; . ./s; echo $?; f() { for x in 1 2; do return 5; done; }; f; echo $?; f() { (return 6; echo no); echo $?; seq 2 | while read x; do return 7; done; echo $?; return; }; f; echo $?"#,
            r#"a 2
s
4
5
6
7
0
"#,
            0,
        ),
    ];
    check("loops", &cases).await;
}

#[tokio::test]
async fn variables_match_bash() {
    let cases = [
        (
            r#"unset u; [ -v u ] || echo unset; u=; [ -v u ] && echo set; [[ -v u ]] && echo set2; a=(1); [ -v 'a[0]' ] && echo elem; [ -v 'a[3]' ] || echo none"#,
            r#"unset
set
set2
elem
none
"#,
            0,
        ),
        (
            r#"declare -A m=(a 1 b 2); echo "${m[a]}${m[b]}"; declare -A n; n[two words]=x; echo "${n[two words]}""#,
            r#"12
x
"#,
            0,
        ),
        (
            r#"HOME=/h; echo ~/a; x=~/b; echo $x; y=p:~/c; echo $y; echo ${z:-~/d}; echo "~/e""#,
            r#"/h/a
/h/b
p:/h/c
/h/d
~/e
"#,
            0,
        ),
        (
            r#"f() { echo f; }; f; unset f; f 2>/dev/null || echo gone; eval -- 'echo ev'; mapfile -d '' q < <(printf 'a\0b\0'); echo "${#q[@]} ${q[1]}""#,
            r#"f
gone
ev
2 b
"#,
            0,
        ),
    ];
    check("variables", &cases).await;
}

#[tokio::test]
async fn files_match_bash() {
    let cases = [
        (
            r#"echo N >a; echo K >b; ln b bk; for o in --preserve= '--preserve=links --preserve='; do cp $o a b 2>/dev/null; echo $?; cp $o /dev/null b 2>/dev/null; echo $?; done; cat b bk; cp -rL /dev/null b 2>/dev/null; echo $?; cat b; cp --preserve a b; echo $?; cat bk"#,
            r#"1
1
1
1
K
K
1
K
0
N
"#,
            0,
        ),
        (
            r#"echo K >b; ln b bk; chmod 444 b; echo N >a; cp a b 2>/dev/null; echo $?; cp -f /dev/null b; echo $?; wc -c <b; cat bk; echo K >c; ln c ck; chmod 444 c; cp -f a c; echo $?; cat c ck"#,
            r#"1
0
0
K
0
N
K
"#,
            0,
        ),
        (
            r#"echo A >file; mv -n file FILE; echo $?; ls | cat; mv -u FILE File; echo $?; ls | cat; mv File file; ls | cat; mkdir d; mv -n d D; ls | cat; cat file; echo 1 >D/f; mv D/ d; echo $?; ls | cat; cat d/f; mv d d 2>/dev/null; echo $?; mkdir e; mv d e E; ls E | cat"#,
            r#"0
FILE
0
File
file
D
file
A
0
d
file
1
1
d
"#,
            0,
        ),
        (
            r#"mkdir d; echo O >x; ln x y; touch -t 200001010000 x; echo K >d/x; cp -au x y d; echo $?; cat d/x d/y; mkdir a b e; echo A >a/x; ln a/x b/x; cp -a a/x b/x e 2>/dev/null; echo $?; cp -r a/. b/. e; echo $?; echo B >b/y; echo A >a/y; cp -r a/. b/. e; echo $?; cat e/y"#,
            r#"0
K
K
1
0
0
B
"#,
            0,
        ),
        (
            r#"echo A >a; echo K >b; ln b bk; cp -a a b; cat b bk; echo B >a; cp --preserve=links a b; cat bk; mkdir d; ln a a2; cp -a a a2 d; stat -c %h d/a; cp -p a a2 d 2>/dev/null; cat d/a2"#,
            r#"A
K
K
2
B
"#,
            0,
        ),
        (
            r#"echo A >a; ln a b; for o in -a -d -f -n -u -p; do cp $o a b 2>/dev/null; echo "$o $?"; done; mv -n a b; echo $?; mv a b 2>/dev/null; echo $?; cat a b"#,
            r#"-a 1
-d 1
-f 1
-n 0
-u 1
-p 1
0
1
A
A
"#,
            0,
        ),
        (
            r#"echo K >b; cp -n /dev/null b; cat b; cp -u /dev/null b; cat b; mkdir d; echo K >d/null; cp -T /dev/null d 2>/dev/null; echo $?; cat d/null; cp /dev/null b d; echo $?; wc -c <d/null"#,
            r#"K
K
1
K
0
0
"#,
            0,
        ),
        (
            r#"mkdir a b; echo N >x; echo K >b/x; mv -t a -t b x 2>/dev/null; echo $?; cp -t a -t b x 2>/dev/null; echo $?; cp --preserve=typo x b/x 2>/dev/null; echo $?; cat b/x; cp --preserve=mode,time x b/x; echo $?; cat b/x"#,
            r#"1
1
1
K
0
N
"#,
            0,
        ),
        (
            r#"mkdir a b d; echo B >b/x; cp a/x b/x d 2>/dev/null; echo "$? $(cat d/x)"; echo A >a/x; cp a/x b/x d 2>/dev/null; echo "$? $(cat d/x)"; cp -n b/x a/x d; echo "$? $(cat d/x)"; cp -n nope d/x 2>/dev/null; echo $?"#,
            r#"1 B
1 A
0 A
1
"#,
            0,
        ),
        (
            r#"mkdir a; echo 1 >a/f; mv a . 2>/dev/null; echo $?; mv a ./ 2>/dev/null; echo $?; cat a/f"#,
            r#"1
1
1
"#,
            0,
        ),
        (
            r#"mkdir -p a/b; echo 1 >a/f; echo 2 >a/b/g; cp -r a/. c; cp -a a d; cp -r a d; find c d | sort"#,
            r#"c
c/b
c/b/g
c/f
d
d/a
d/a/b
d/a/b/g
d/a/f
d/b
d/b/g
d/f
"#,
            0,
        ),
        (
            r#"echo 1 >f; echo 2 >g; cp -n f g; cat g; cp -v f h; mkdir t; cp -t t f g; ls t; cp f g nodir 2>/dev/null || echo "rc $?""#,
            r#"2
'f' -> 'h'
f
g
rc 1
"#,
            0,
        ),
        (
            r#"mkdir d; echo keep >f; mv d f 2>/dev/null || echo "rc $?"; cat f; mkdir -p x/d; mv f x/d; mv x/d/f d; cat d/f; mv -v d e; mv -n e/f x; ls x | cat"#,
            r#"rc 1
keep
keep
renamed 'd' -> 'e'
d
f
"#,
            0,
        ),
        (
            r#"mkdir a b; echo 1 >a/f; echo 2 >b/f; mkdir t; cp a/f b/f t 2>/dev/null; echo $?; cat t/f; mv a/f b/f t 2>/dev/null; echo $?"#,
            r#"1
1
1
"#,
            0,
        ),
        (
            r#"touch -d '2020-01-02 03:04:05' f; stat -c %Y f | wc -c; touch -r f g; [ f -nt g ] || echo same; touch -t 202001020305 h; [ h -nt f ] && echo newer; touch -c no; [ -e no ] || echo none"#,
            r#"11
same
newer
none
"#,
            0,
        ),
        (
            r#"mkdir -v m; mkdir m 2>/dev/null || echo "rc $?"; mkdir -p m/n/o; ls -R m | cat"#,
            r#"mkdir: created directory 'm'
rc 1
m:
n

m/n:
o

m/n/o:
"#,
            0,
        ),
        (
            r#"[ -e /dev/null ] && echo e; [ -f /dev/null ] || echo nf; [ -c /dev/null ] && echo c; printf '#!/bin/sh\n' >s; [ -x s ] && echo x; echo t >t; [ -x t ] || echo nx"#,
            r#"e
nf
c
x
nx
"#,
            0,
        ),
    ];
    check("files", &cases).await;
}

#[tokio::test]
async fn text_tools_match_bash() {
    let cases = [
        (
            r#"seq 9 >f; for n in 1TiB 1m 1mB 1T K +K; do head -n $n f 2>/dev/null | wc -l; tail -n $n f 2>/dev/null | wc -l; done; tail -c +K f 2>/dev/null; echo $?; mkdir d; ls -d --indicator-style=file-type d | cat; ls -d --indicator-style=bad -p d 2>/dev/null | cat"#,
            r#"9
9
9
9
9
9
9
9
9
9
0
0
1
d/
"#,
            0,
        ),
        (
            r#"printf 'é4\né3\né2\né1\n' >f; sort -su -k1.3,1.3 f; sort -su -k1.2,1.2 f; printf 'x\ny\n' | head -n 1iB 2>/dev/null; printf 'x\ny\n' | tail -c 1KiB"#,
            r#"é1
é2
é3
é4
é4
x
y
"#,
            0,
        ),
        (
            r#"mkdir d; ls -dp d | cat; ls -d d | cat; ls -p --indicator-style=none | cat; ls --indicator-style=none -p | cat; HOME=/h; x=a\:~/b; echo "$x"; x=a:~/b; echo "$x""#,
            r#"d/
d
d
d/
a:~/b
a:/h/b
"#,
            0,
        ),
        (
            r#"printf 'a b\nB c\n\nb\n' >f; printf 'x\nb\n' >g; grep -si B f; grep -A1 '^b' g f; grep -c b f g; grep -o -v b f; echo $?"#,
            r#"a b
B c
b
g:b
--
f:b
f:2
g:1
0
"#,
            0,
        ),
        (
            r#"printf '12345' >f; head -c -2 f; echo; tail -c +4 f; echo; seq 5 | tail -n -2; seq 5 | head -n +2; seq 3 >s; head -c 1K s | wc -c; tail -n0 s s"#,
            r#"123
45
4
5
1
2
6
"#,
            0,
        ),
        (
            r#"dirname a/b c /x/y/ z; printf 'a\tb' | wc -L; printf 'ab\tc\n' | fold -w4; : >e; stat -c %F e; expr abc : 'a\(.\)'"#,
            r#"a
.
/x
.
9
ab
	
c
regular empty file
b
"#,
            0,
        ),
        (
            r#"printf 'a\n\nb\n' >f; nl f; nl -bn f; echo x | xargs false; echo $?; echo x | xargs nosuchprog 2>/dev/null; echo $?; mkdir d; ls | cat; for x in $(ls); do echo "<$x>"; done"#,
            r#"     1	a
       
     2	b
       a
       
       b
123
127
d
f
<d>
<f>
"#,
            0,
        ),
        (
            r#"seq 3 >a; printf '1\nx\n3\n4' >b; diff a b | cat; diff a b | grep -c '^>'; diff -u a b | tail -n +3"#,
            r#"2c2
< 2
---
> x
3a4
> 4
\ No newline at end of file
2
@@ -1,3 +1,4 @@
 1
-2
+x
 3
+4
\ No newline at end of file
"#,
            0,
        ),
    ];
    check("text_tools", &cases).await;
}

#[tokio::test]
async fn programs_match_bash() {
    let cases = [
        (
            r#"grep() { echo own; }; echo abc >f; egrep 'a|x' f; fgrep z f; echo $?; echo a.b | fgrep .; grep; type grep | head -1"#,
            r#"abc
1
a.b
own
grep is a function
"#,
            0,
        ),
        (
            r#"sort() { echo own; }; sort; egrep() { echo own; }; echo ab >f; egrep a f; unset -f egrep; egrep 'x|a' f 2>/dev/null; fgrep a. f 2>/dev/null; echo $?"#,
            r#"own
own
ab
1
"#,
            0,
        ),
        (
            r#"mkdir d; ./d 2>/dev/null; echo $?; ./none 2>/dev/null; echo $?; ./d 2>/dev/null | cat; echo ${PIPESTATUS[0]}"#,
            r#"126
127
126
"#,
            0,
        ),
        (
            r#"printf 'echo "$0 $1 $#"\nexit 5\n' >s.sh; ./s.sh 'a b' c; echo $?; mkdir 'd e'; printf '#!/bin/sh\necho "sh $1"\n' >'d e/t'; 'd e/t' q; cd 'd e'; ../s.sh up"#,
            r#"./s.sh a b 2
5
sh q
../s.sh up 1
"#,
            5,
        ),
        (
            r#"printf '#!/usr/bin/env -S bash -e\nfalse\necho no\n' >s; ./s; echo $?; printf '#!/usr/bin/nosuch\n' >n; ./n 2>/dev/null; echo $?; echo in | xargs ./s.sh 2>/dev/null; echo $?"#,
            r#"1
126
127
"#,
            0,
        ),
        (
            r#"mkdir bin; printf '#!/bin/bash\necho "tool $*"\n' >bin/tool; PATH="$PWD/bin:$PATH"; tool 1; export PATH; bash -c 'tool 2'; PATH=nowhere:bin:$PATH tool 3"#,
            r#"tool 1
tool 2
tool 3
"#,
            0,
        ),
        (
            r#"/usr/bin/printf '%s|' 'a\(b' '(x)' '*' '{a,b}' 'c\d'; echo; /bin/echo hi; '/c/Windows/System32/where.exe' //Q cmd; echo $?; cmd //c 'echo a& echo b' | tr -d '\r'"#,
            r#"a\(b|(x)|*|{a,b}|c\d|
hi
0
a
b
"#,
            0,
        ),
    ];
    check("programs", &cases).await;
}
