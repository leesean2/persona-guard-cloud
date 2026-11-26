# terraform 기본 규칙 세트(recommended)에 문서화·명명 규칙을 더한다.
# CloudStack 전용 tflint 플러그인은 없어서, 프로바이더별 보안 규칙은 policy/ 의 Rego 정책이 맡는다.
plugin "terraform" {
  enabled = true
  preset  = "all"
}
