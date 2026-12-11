// Package conc 提供结构化并发监督原语（Nursery、RunScoped、RunWait）。
package conc

import "errors"

var ErrNurseryNotInitialized = errors.New("conc: nursery is not initialized")

var ErrNurseryClosed = errors.New("conc: nursery is closed or waiting and rejects new tasks")

var ErrNilTask = errors.New("conc: task callback must not be nil")

var ErrTaskPanicked = errors.New("conc: supervised goroutine panicked")

var ErrMutexNotInitialized = errors.New("conc: CtxMutex is not initialized")

var ErrNilContext = errors.New("conc: context must not be nil")
