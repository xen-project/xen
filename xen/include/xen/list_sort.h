#ifndef _LINUX_LIST_SORT_H
#define _LINUX_LIST_SORT_H

#include <xen/compiler.h>
#include <xen/types.h>

struct list_head;

typedef int __nonnull(2, 3) (*list_cmp_func_t)(void *priv,
		struct list_head *a, struct list_head *b);

__nonnull(2, 3)
void list_sort(void *priv, struct list_head *head, list_cmp_func_t cmp);
#endif
