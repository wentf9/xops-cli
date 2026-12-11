package ports

type RemoteFSPort interface {
	ReadLink(string) (string, error)
}
