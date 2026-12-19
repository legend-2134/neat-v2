import Lake
open Lake DSL

package «xmr-ptlc» where

@[default_target]
lean_lib XmrPtlc where

lean_exe genvectors where
  root := `GenVectors
