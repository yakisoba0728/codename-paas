// Package lifecycle tracks completion of a supervised service.
package lifecycle

type Task struct {
	done chan struct{}
	err  error
}

func Start(run func() error) *Task {
	task := &Task{done: make(chan struct{})}
	go func() {
		defer close(task.done)
		task.err = run()
	}()
	return task
}

func (t *Task) Wait() error {
	<-t.done
	return t.err
}
